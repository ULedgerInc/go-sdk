package credential

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
)

type goldenVector struct {
	KeyType                  string                               `json:"keyType"`
	PublicKeyHex             string                               `json:"publicKeyHex"`
	ChainId                  string                               `json:"chainId"`
	IdentityCredentialJws    string                               `json:"identityCredentialJws"`
	StatusListCleanJws       string                               `json:"statusListCleanJws"`
	StatusListRevokedJws     string                               `json:"statusListRevokedJws"`
	SignedResolutionEnvelope transaction.SignedResolutionEnvelope `json:"signedResolutionEnvelope"`
}

var goldenKeyTypes = map[string]crypto.KeyType{
	"mldsa87": crypto.KeyTypeMlDSA87,
}

func loadVector(t *testing.T, name string) goldenVector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "golden", name+".json"))
	if err != nil {
		t.Fatalf("golden vector %s missing (copy from node repo): %v", name, err)
	}
	var v goldenVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

var fixedNow = time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)

func TestVerifyGoldenCredentialsAllKeyTypes(t *testing.T) {
	for name, kt := range goldenKeyTypes {
		v := loadVector(t, name)
		cred, err := VerifyCredentialJWT(v.IdentityCredentialJws, VerifyOptions{
			KeyType: kt, SignerPublicKeyHex: v.PublicKeyHex,
			StatusListJWS: v.StatusListCleanJws, Now: fixedNow,
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if cred.Iss != "did:ulnet:chain-1" || cred.Sub != "did:ulnet:chain-1:aa11" {
			t.Errorf("%s: iss/sub %q %q", name, cred.Iss, cred.Sub)
		}
	}
}

func TestVerifyDetectsRevocation(t *testing.T) {
	v := loadVector(t, "mldsa87")
	_, err := VerifyCredentialJWT(v.IdentityCredentialJws, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: v.PublicKeyHex,
		StatusListJWS: v.StatusListRevokedJws, Now: fixedNow,
	})
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked error, got %v", err)
	}
}

func TestVerifyDetectsExpiry(t *testing.T) {
	v := loadVector(t, "mldsa87")
	_, err := VerifyCredentialJWT(v.IdentityCredentialJws, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: v.PublicKeyHex,
		Now: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err == nil {
		t.Fatal("expected expiry error")
	}
}

func TestVerifyRejectsTamperAndAlgConfusion(t *testing.T) {
	v := loadVector(t, "mldsa87")
	parts := strings.Split(v.IdentityCredentialJws, ".")
	tampered := parts[0] + "." + strings.Replace(parts[1], "a", "b", 1) + "." + parts[2]
	if _, err := VerifyCredentialJWT(tampered, VerifyOptions{KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: v.PublicKeyHex, Now: fixedNow}); err == nil {
		t.Error("tampered payload accepted")
	}
	substituted := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256K","typ":"vc+jwt"}`)) + "." + parts[1] + "." + parts[2]
	if _, err := VerifyCredentialJWT(substituted, VerifyOptions{KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: v.PublicKeyHex, Now: fixedNow}); err == nil {
		t.Error("alg substitution accepted")
	}
}

func buildLocalCredential(statusURL string, iat, exp int64) CredentialPayload {
	return CredentialPayload{
		VerifiableCredential: VerifiableCredential{
			Context:    []string{ContextCredentialsV2, ContextULedgerV1},
			Id:         "urn:uledger:cred:chain-1:1:0",
			Type:       []string{TypeVerifiableCredential, TypeULedgerIdentityCredential},
			Issuer:     "did:ulnet:chain-1",
			ValidFrom:  time.Unix(iat, 0).UTC().Format(time.RFC3339),
			ValidUntil: time.Unix(exp, 0).UTC().Format(time.RFC3339),
			CredentialSubject: CredentialSubject{
				Id: "did:ulnet:chain-1:aa11", Role: "admin",
			},
			CredentialStatus: &CredentialStatus{
				Type: TypeBitstringStatusListEntry, StatusPurpose: StatusPurposeRevocation,
				StatusListIndex: "0", StatusListCredential: statusURL,
			},
		},
		Iss: "did:ulnet:chain-1", Sub: "did:ulnet:chain-1:aa11", Jti: "urn:uledger:cred:chain-1:1:0",
		Iat: iat, Exp: exp,
	}
}

func buildLocalStatusList(id string, iat, exp int64) CredentialPayload {
	return CredentialPayload{
		VerifiableCredential: VerifiableCredential{
			Context:    []string{ContextCredentialsV2, ContextULedgerV1},
			Id:         id,
			Type:       []string{TypeVerifiableCredential, TypeBitstringStatusListCredential},
			Issuer:     "did:ulnet:chain-1",
			ValidFrom:  time.Unix(iat, 0).UTC().Format(time.RFC3339),
			ValidUntil: time.Unix(exp, 0).UTC().Format(time.RFC3339),
			CredentialSubject: CredentialSubject{
				Id: id + "#list", StatusPurpose: StatusPurposeRevocation,
			},
		},
		Iss: "did:ulnet:chain-1", Sub: id + "#list", Jti: id,
		Iat: iat, Exp: exp,
	}
}

func TestVerifyRejectsExpiredStatusList(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	pub := key.GetPublicKeyHex(true)
	statusURL := "https://node.example/identity/credentials/status/chain-1/1"

	credIat := fixedNow.Add(-24 * time.Hour).Unix()
	credExp := fixedNow.Add(24 * time.Hour).Unix()
	credJws := buildToken(t, key, AlgMLDSA87, TypVCJWT, buildLocalCredential(statusURL, credIat, credExp))

	pastIat := fixedNow.Add(-2 * 365 * 24 * time.Hour).Unix()
	pastExp := fixedNow.Add(-24 * time.Hour).Unix()
	expiredList := buildToken(t, key, AlgMLDSA87, TypVCJWT, buildLocalStatusList(statusURL, pastIat, pastExp))

	_, err := VerifyCredentialJWT(credJws, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: pub,
		StatusListJWS: expiredList, Now: fixedNow,
	})
	if err == nil || !strings.Contains(err.Error(), "status list expired") {
		t.Fatalf("expected status list expired error, got %v", err)
	}
}

func TestVerifyRejectsMismatchedStatusListBinding(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	pub := key.GetPublicKeyHex(true)
	statusURL := "https://node.example/identity/credentials/status/chain-1/1"
	wrongURL := "https://node.example/identity/credentials/status/chain-1/other-list"

	credIat := fixedNow.Add(-24 * time.Hour).Unix()
	credExp := fixedNow.Add(24 * time.Hour).Unix()
	credJws := buildToken(t, key, AlgMLDSA87, TypVCJWT, buildLocalCredential(statusURL, credIat, credExp))

	listIat := fixedNow.Add(-24 * time.Hour).Unix()
	listExp := fixedNow.Add(24 * time.Hour).Unix()
	mismatchedList := buildToken(t, key, AlgMLDSA87, TypVCJWT, buildLocalStatusList(wrongURL, listIat, listExp))

	_, err := VerifyCredentialJWT(credJws, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: pub,
		StatusListJWS: mismatchedList, Now: fixedNow,
	})
	if err == nil || !strings.Contains(err.Error(), "status list does not match credential status entry") {
		t.Fatalf("expected status list binding error, got %v", err)
	}
}

func TestVerifySignedResolutionGolden(t *testing.T) {
	for name := range goldenKeyTypes {
		v := loadVector(t, name)
		payload, err := VerifySignedResolution(v.SignedResolutionEnvelope, "chain-1")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.Contains(string(payload), "did:ulnet:chain-1:aa11") {
			t.Errorf("%s payload = %s", name, payload)
		}
		if _, err := VerifySignedResolution(v.SignedResolutionEnvelope, "other-chain"); err == nil {
			t.Errorf("%s: wrong chain accepted", name)
		}
	}
}

func TestVerifySignedResolutionPinnedSignerKey(t *testing.T) {
	v := loadVector(t, "mldsa87")
	if _, err := VerifySignedResolution(v.SignedResolutionEnvelope, "chain-1", v.PublicKeyHex); err != nil {
		t.Fatalf("matching pinned key must pass: %v", err)
	}
	if _, err := VerifySignedResolution(v.SignedResolutionEnvelope, "chain-1", "AB12CD"); err == nil {
		t.Error("wrong pinned key must fail")
	} else if !strings.Contains(err.Error(), "signer key does not match pinned key") {
		t.Errorf("unexpected error for wrong pinned key: %v", err)
	}
}

func TestVerifySignedResolutionRequiresResolutionDomain(t *testing.T) {
	freshness := transaction.ResolutionFreshness{ChainId: "chain-1", HeadHeight: 5, HeadBlockHash: "bh", SignedAt: "2026-08-01T00:00:00Z"}
	freshnessJSON, err := json.Marshal(freshness)
	if err != nil {
		t.Fatal(err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"id":"did:ulnet:chain-1:aa11"}`))
	input := resolutionSigningInput(freshnessJSON, payloadB64)
	for _, kt := range []crypto.KeyType{crypto.KeyTypeMlDSA87, crypto.KeyTypeMlDSA87, crypto.KeyTypeMlDSA87} {
		key := seededKey(t, kt)
		envelope := func(sig []byte, err error) transaction.SignedResolutionEnvelope {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: sign: %v", kt, err)
			}
			return transaction.SignedResolutionEnvelope{
				Payload:   payloadB64,
				Freshness: freshness,
				Signer:    transaction.ResolutionSigner{PublicKey: key.GetPublicKeyHex(true), KeyType: kt},
				Signature: crypto.BytesToHex(sig),
			}
		}
		if _, err := VerifySignedResolution(envelope(key.SignWithContext(crypto.DomainDIDResolution, input)), "chain-1"); err != nil {
			t.Fatalf("%s: resolution signed under its domain rejected: %v", kt, err)
		}
		if _, err := VerifySignedResolution(envelope(key.SignData(input)), "chain-1"); err == nil {
			t.Fatalf("%s: raw-signed resolution accepted", kt)
		}
		if _, err := VerifySignedResolution(envelope(key.SignWithContext(crypto.DomainOperatorLogin, input)), "chain-1"); err == nil {
			t.Fatalf("%s: resolution signed under the operator-login domain accepted", kt)
		}
	}
}

// The signing key is held here because the cross-check verifies the block
// signature, and a golden vector carries only a public key.
func TestVerifyCrossChecksIssuerKeyAgainstBlockSigner(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	publicKeyHex := key.GetPublicKeyHex(true)
	token := mintCredential(t, key, AlgMLDSA87, nil, "chain-1")

	if _, err := VerifyCredentialJWT(token, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: publicKeyHex,
		ProofPackage: signedProof(t, "chain-1", key), Now: fixedNow,
	}); err != nil {
		t.Fatalf("matching block signer must pass: %v", err)
	}

	// An instance id names the signer by fingerprint, so the cross-check hashes
	// the issuer key the credential carries and compares that. A block another
	// member signed is well formed, which leaves the comparison as the only
	// thing that can refuse it.
	if _, err := VerifyCredentialJWT(token, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: publicKeyHex,
		ProofPackage: signedProof(t, "chain-1", otherSeededKey(t, crypto.KeyTypeMlDSA87)), Now: fixedNow,
	}); err == nil {
		t.Error("mismatched block signer key must fail")
	}

	if _, err := VerifyCredentialJWT(token, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: publicKeyHex,
		ProofPackage: signedProof(t, "other-chain", key), Now: fixedNow,
	}); err == nil {
		t.Error("issuer chain mismatch must fail")
	}
}

// The kid a vector carries is the key fingerprint, the same value that ends
// the instance id of a block the chain signed, so a verifier holding either
// can match the credential to its signer. The node writes these vectors and
// both SDKs read them, so this pins the three copies together.
func TestGoldenVectorKidIsTheKeyFingerprint(t *testing.T) {
	for name := range goldenKeyTypes {
		v := loadVector(t, name)
		want, err := crypto.KeyFingerprint(v.PublicKeyHex)
		if err != nil {
			t.Fatalf("%s: KeyFingerprint: %v", name, err)
		}
		header, _, _, _, err := ParseCompactJWS(v.IdentityCredentialJws)
		if err != nil {
			t.Fatalf("%s: ParseCompactJWS: %v", name, err)
		}
		_, got, found := strings.Cut(header.Kid, "#node-")
		if !found {
			t.Fatalf("%s: kid %q has no #node- segment", name, header.Kid)
		}
		if got != want {
			t.Errorf("%s: kid fingerprint = %q, want %q", name, got, want)
		}
	}
}
