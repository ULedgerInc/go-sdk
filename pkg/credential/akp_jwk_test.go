package credential

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
)

// signedProof builds a package whose block really was signed by the key it
// names: the instance id fingerprints that key, the block carries the key and
// its type, and the node signature is that key's over the block hash.
func signedProof(t *testing.T, chainId string, key crypto.ULKey) *transaction.TxInclusionProofPackage {
	t.Helper()
	publicKeyHex := key.GetPublicKeyHex(true)
	fingerprint, err := crypto.KeyFingerprint(publicKeyHex)
	if err != nil {
		t.Fatalf("KeyFingerprint: %v", err)
	}
	block := &transaction.UL_Block{
		BlockchainId:    chainId,
		InstanceId:      chainId + fingerprint,
		SignerPublicKey: publicKeyHex,
		SignerKeyType:   key.GetType(),
		Hash:            "AB12",
	}
	sig, err := key.SignWithContext(crypto.DomainBlock, []byte(block.Hash))
	if err != nil {
		t.Fatalf("SignWithContext: %v", err)
	}
	block.NodeSignature = crypto.BytesToHex(sig)
	return &transaction.TxInclusionProofPackage{Block: block}
}

// otherSeededKey is a second key, distinct from seededKey's, for the cases
// that need two parties.
func otherSeededKey(t *testing.T, kt crypto.KeyType) crypto.ULKey {
	t.Helper()
	key, err := crypto.GetKeyByType(kt, crypto.GetHasherByType(kt))
	if err != nil {
		t.Fatalf("GetKeyByType: %v", err)
	}
	if err := key.GenerateKeyFromSeed(bytes.Repeat([]byte{23}, 32)); err != nil {
		t.Fatalf("GenerateKeyFromSeed: %v", err)
	}
	return key
}

// unsignedProof builds the package a caller can assemble from two string
// fields: the fingerprint in the instance id matches, and nothing else is
// there. It is what the signature check exists to refuse.
func unsignedProof(t *testing.T, chainId, publicKeyHex string) *transaction.TxInclusionProofPackage {
	t.Helper()
	fingerprint, err := crypto.KeyFingerprint(publicKeyHex)
	if err != nil {
		t.Fatalf("KeyFingerprint: %v", err)
	}
	return &transaction.TxInclusionProofPackage{
		Block: &transaction.UL_Block{BlockchainId: chainId, InstanceId: chainId + fingerprint},
	}
}

// mintedStatusURL is where a minted credential says its status list lives.
const mintedStatusURL = "https://node.example/identity/credentials/status/chain-1/1"

// mintStatusList re-signs a golden vector's clean status list with the key
// given, so a credential whose key is read off its own header is checked for
// revocation by that same key. This SDK reads status lists and builds none, so
// the encoded bitstring comes from a vector.
func mintStatusList(t *testing.T, key crypto.ULKey, alg string) string {
	t.Helper()
	v := loadVector(t, "mldsa87")
	_, payloadJSON, _, _, err := ParseCompactJWS(v.StatusListCleanJws)
	if err != nil {
		t.Fatalf("ParseCompactJWS: %v", err)
	}
	var list CredentialPayload
	if err := json.Unmarshal(payloadJSON, &list); err != nil {
		t.Fatalf("status list payload: %v", err)
	}
	list.Id = mintedStatusURL
	list.Iat = fixedNow.Add(-time.Hour).Unix()
	list.Exp = fixedNow.Add(time.Hour).Unix()
	header, err := json.Marshal(Header{Alg: alg, Typ: TypVCJWT})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	sig, err := key.SignData([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// akpHeaderJwk is the header an ML-DSA-87 credential carries, which is what a
// verifier taking the key off the token reads.
func akpHeaderJwk(t *testing.T, key crypto.ULKey) *HeaderJwk {
	t.Helper()
	jwk, err := NewAkpJwk(crypto.KeyTypeMlDSA87, key.GetPublicKeyHex(true))
	if err != nil {
		t.Fatalf("NewAkpJwk: %v", err)
	}
	return &HeaderJwk{Akp: jwk}
}

// mintCredential signs a complete identity credential with the key given, so a
// test can hold the signing key and still present a token that passes every
// check except the one it pins.
func mintCredential(t *testing.T, key crypto.ULKey, alg string, jwk *HeaderJwk, chainId string) string {
	t.Helper()
	header, err := json.Marshal(Header{Alg: alg, Typ: TypVCJWT, Jwk: jwk})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(CredentialPayload{
		VerifiableCredential: VerifiableCredential{
			Context: []string{ContextCredentialsV2},
			Type:    []string{TypeVerifiableCredential},
			Issuer:  ChainIssuer(chainId),
			CredentialStatus: &CredentialStatus{
				Type: TypeBitstringStatusListEntry, StatusPurpose: StatusPurposeRevocation,
				StatusListIndex: "0", StatusListCredential: mintedStatusURL,
			},
		},
		Iss: ChainIssuer(chainId),
		Sub: ChainIssuer(chainId) + ":aa11",
		Iat: fixedNow.Add(-time.Hour).Unix(),
		Exp: fixedNow.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, err := key.SignData([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// TestAkpJwkRoundTripsAKey pins that a key survives the trip through the AKP
// shape unchanged, which is what lets a verifier take its key from the token.
func TestAkpJwkRoundTripsAKey(t *testing.T) {
	v := loadVector(t, "mldsa87")
	jwk, err := NewAkpJwk(crypto.KeyTypeMlDSA87, v.PublicKeyHex)
	if err != nil {
		t.Fatalf("NewAkpJwk: %v", err)
	}
	back, err := jwk.PublicKeyHex()
	if err != nil {
		t.Fatalf("PublicKeyHex: %v", err)
	}
	if back != v.PublicKeyHex {
		t.Errorf("key changed in the round trip:\n got %s\nwant %s", back, v.PublicKeyHex)
	}
}

// TestAkpJwkRefusesWhatItCannotRepresent keeps a key the shape would publish
// wrongly from reaching a verifier: a curve key has coordinates this shape
// drops, and an ML-DSA-87 key is exactly 2592 bytes.
func TestAkpJwkRefusesWhatItCannotRepresent(t *testing.T) {
	if _, err := NewAkpJwk(crypto.KeyTypeED25519, "00ff"); err == nil {
		t.Error("a curve key must not encode as AKP")
	}
	if _, err := NewAkpJwk(crypto.KeyTypeMlDSA87, "00ff"); err == nil {
		t.Error("a key of the wrong length must be refused")
	}
	short := &AkpJwk{Kty: AkpKty, Alg: AlgMLDSA87, Pub: "AAAA"}
	if _, err := short.PublicKeyHex(); err == nil {
		t.Error("a short pub must be refused when read back")
	}
	wrongKty := &AkpJwk{Kty: "EC", Alg: AlgMLDSA87, Pub: "AAAA"}
	if _, err := wrongKty.PublicKeyHex(); err == nil {
		t.Error("a jwk must carry the AKP kty to be read")
	}
	// A stock library keys off the JWK's own alg, so reading a key whose alg
	// disagrees would make the two verifiers differ on the same bytes.
	v := loadVector(t, "mldsa87")
	good, err := NewAkpJwk(crypto.KeyTypeMlDSA87, v.PublicKeyHex)
	if err != nil {
		t.Fatalf("NewAkpJwk: %v", err)
	}
	wrongAlg := &AkpJwk{Kty: AkpKty, Alg: "ML-DSA-65", Pub: good.Pub}
	if _, err := wrongAlg.PublicKeyHex(); err == nil {
		t.Error("a jwk naming another ML-DSA parameter set must be refused")
	}
}

// TestHeaderJwkDecodesIntoTheArmItsKtyNames pins the dispatch. Reading an AKP
// key as a curve key, or the reverse, would hand a verifier a key with no
// material in it.
func TestHeaderJwkDecodesIntoTheArmItsKtyNames(t *testing.T) {
	for name, wantAkp := range map[string]bool{"mldsa87": true, "ed25519": false, "secp256k1": false} {
		v := loadVector(t, name)
		header, _, _, _, err := ParseCompactJWS(v.IdentityCredentialJws)
		if err != nil {
			t.Fatalf("%s: ParseCompactJWS: %v", name, err)
		}
		if header.Jwk == nil {
			t.Fatalf("%s: header carries no jwk", name)
		}
		if (header.Jwk.Akp != nil) != wantAkp || (header.Jwk.Curve != nil) == wantAkp {
			t.Errorf("%s: decoded into the wrong arm: %+v", name, header.Jwk)
		}
	}
}

// TestVerifyTakesTheKeyFromTheHeader pins the path that replaces the retired
// ulPublicKeyHex fallback: with nothing pinned, the signer key comes from the
// AKP jwk the token carries, and the proof block that key signed is what binds
// it to the chain. The token is minted here because the block has to be
// signed by the same key, and a golden vector carries only a public key.
func TestVerifyTakesTheKeyFromTheHeader(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	cred, err := VerifyCredentialJWT(mintCredential(t, key, AlgMLDSA87, akpHeaderJwk(t, key), "chain-1"), VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceHeader,
		ProofPackage:  signedProof(t, "chain-1", key),
		StatusListJWS: mintStatusList(t, key, AlgMLDSA87), Now: fixedNow,
	})
	if err != nil {
		t.Fatalf("verifying with the header key: %v", err)
	}
	if cred.Iss != "did:ulnet:chain-1" {
		t.Errorf("iss = %q", cred.Iss)
	}
}

// TestVerifyRejectsAnUnsignedProofBlock pins the other half of the pairing. A
// package naming the right fingerprint but carrying no signed block binds
// nothing: anyone holding the token can write those two fields.
func TestVerifyRejectsAnUnsignedProofBlock(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	_, err := VerifyCredentialJWT(mintCredential(t, key, AlgMLDSA87, akpHeaderJwk(t, key), "chain-1"), VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceHeader,
		ProofPackage: unsignedProof(t, "chain-1", key.GetPublicKeyHex(true)), Now: fixedNow,
	})
	if err == nil {
		t.Fatal("a proof block with no signature must be refused")
	}
	if !strings.Contains(err.Error(), "proof block") {
		t.Errorf("the refusal must name the proof block, got: %v", err)
	}
}

// TestVerifyRejectsAProofBlockSignedByAnotherKey pins that the signature is
// verified against the key the block names.
func TestVerifyRejectsAProofBlockSignedByAnotherKey(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	pkg := signedProof(t, "chain-1", key)
	sig, err := otherSeededKey(t, crypto.KeyTypeMlDSA87).SignWithContext(crypto.DomainBlock, []byte(pkg.Block.Hash))
	if err != nil {
		t.Fatalf("SignWithContext: %v", err)
	}
	pkg.Block.NodeSignature = crypto.BytesToHex(sig)

	_, err = VerifyCredentialJWT(mintCredential(t, key, AlgMLDSA87, akpHeaderJwk(t, key), "chain-1"), VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceHeader,
		ProofPackage: pkg, Now: fixedNow,
	})
	if err == nil {
		t.Fatal("a proof block carrying another key's signature must be refused")
	}
}

// TestVerifyReportsAMissingKeyPlainly keeps the old error text, which named a
// field the node has stopped emitting, from outliving the field. A curve chain
// pins its key, so the message has to say what a caller should do.
func TestVerifyReportsAMissingKeyPlainly(t *testing.T) {
	v := loadVector(t, "secp256k1")
	_, err := VerifyCredentialJWT(v.IdentityCredentialJws, VerifyOptions{
		KeyType: crypto.KeyTypeSecp256k1, StatusListJWS: v.StatusListCleanJws, Now: fixedNow,
	})
	if err == nil {
		t.Fatal("a curve credential with no pinned key must fail")
	}
	if strings.Contains(err.Error(), "ulPublicKeyHex") {
		t.Errorf("the error still names a retired field: %v", err)
	}
}

// TestHeaderJwkMarshalsBackToOneShape pins that writing a header produces the
// member set the key type calls for, since a stock library reads these bytes.
func TestHeaderJwkMarshalsBackToOneShape(t *testing.T) {
	v := loadVector(t, "mldsa87")
	jwk, err := NewAkpJwk(crypto.KeyTypeMlDSA87, v.PublicKeyHex)
	if err != nil {
		t.Fatalf("NewAkpJwk: %v", err)
	}
	encoded, err := json.Marshal(&HeaderJwk{Akp: jwk})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(encoded, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, member := range []string{"kty", "alg", "pub"} {
		if _, ok := out[member]; !ok {
			t.Errorf("AKP jwk is missing %q: %v", member, out)
		}
	}
	for _, member := range []string{"crv", "x", "y", "priv"} {
		if _, ok := out[member]; ok {
			t.Errorf("AKP jwk must not carry %q: %v", member, out)
		}
	}
}

// TestVerifyRefusesTheHeaderKeyByDefault pins the fail-closed default. A key
// the token carries says nothing about who issued it, so a caller that pins
// none and asks for nothing gets a refusal, the behaviour this SDK had before
// the header carried a key at all.
func TestVerifyRefusesTheHeaderKeyByDefault(t *testing.T) {
	v := loadVector(t, "mldsa87")
	_, err := VerifyCredentialJWT(v.IdentityCredentialJws, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, StatusListJWS: v.StatusListCleanJws, Now: fixedNow,
	})
	if err == nil {
		t.Fatal("an unpinned call must refuse the self-asserted key unless it asks for it")
	}
	if !strings.Contains(err.Error(), "KeySourceHeader") {
		t.Errorf("the refusal must say how to opt in, got: %v", err)
	}
}

// TestVerifyRejectsAForgedCredential pins what the opt-in protects. The forger
// signs a payload naming a chain they do not run and publishes the key they
// signed it with, so the token verifies against itself. A pinned key is what
// separates that from a credential the chain issued.
func TestVerifyRejectsAForgedCredential(t *testing.T) {
	v := loadVector(t, "mldsa87")
	forger := seededKey(t, crypto.KeyTypeMlDSA87)
	jwk, err := NewAkpJwk(crypto.KeyTypeMlDSA87, forger.GetPublicKeyHex(true))
	if err != nil {
		t.Fatalf("NewAkpJwk: %v", err)
	}
	header, err := json.Marshal(Header{Alg: AlgMLDSA87, Typ: TypVCJWT, Jwk: &HeaderJwk{Akp: jwk}})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"iss": "did:ulnet:chain-1", "sub": "did:ulnet:chain-1:aa11"})
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, err := forger.SignData([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	forged := input + "." + base64.RawURLEncoding.EncodeToString(sig)

	// Pinned to the real chain key, the forgery fails on the signature.
	if _, err := VerifyCredentialJWT(forged, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: v.PublicKeyHex, Now: fixedNow,
	}); err == nil {
		t.Error("a token signed by another key must fail against a pinned key")
	}

	// Unpinned and without the opt-in, it never reaches a signature check.
	if _, err := VerifyCredentialJWT(forged, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, Now: fixedNow,
	}); err == nil {
		t.Error("a forged token must fail when no key is pinned")
	}
}

// TestHeaderJwkReadsAnEd25519Key pins that a key a stock library can take from
// the header is one this SDK can take too. Ed25519 publishes the whole key in
// "x"; secp256k1 publishes coordinates, which stays pinned by the caller.
func TestHeaderJwkReadsAnEd25519Key(t *testing.T) {
	v := loadVector(t, "ed25519")
	header, _, _, _, err := ParseCompactJWS(v.IdentityCredentialJws)
	if err != nil {
		t.Fatalf("ParseCompactJWS: %v", err)
	}
	got, err := header.Jwk.PublicKeyHex()
	if err != nil {
		t.Fatalf("PublicKeyHex: %v", err)
	}
	if got != v.PublicKeyHex {
		t.Errorf("key from header:\n got %s\nwant %s", got, v.PublicKeyHex)
	}

	sec := loadVector(t, "secp256k1")
	secHeader, _, _, _, err := ParseCompactJWS(sec.IdentityCredentialJws)
	if err != nil {
		t.Fatalf("ParseCompactJWS: %v", err)
	}
	if _, err := secHeader.Jwk.PublicKeyHex(); err == nil {
		t.Error("a secp256k1 jwk holds coordinates this SDK has no decoder for")
	}
}

// TestVerifySaysWhichStepIsMissing keeps the refusal honest when a caller has
// already opted in. A token minted before the header carried a key has no jwk
// at all, and telling that caller to opt in names a step they took.
func TestVerifySaysWhichStepIsMissing(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeED25519)
	bare := buildToken(t, key, AlgEdDSA, TypVCJWT, map[string]string{"iss": "did:ulnet:chain-1"})
	_, err := VerifyCredentialJWT(bare, VerifyOptions{
		KeyType: crypto.KeyTypeED25519, KeySource: KeySourceHeader,
		ProofPackage: signedProof(t, "chain-1", key), Now: fixedNow,
	})
	if err == nil {
		t.Fatal("a token with no jwk and no pinned key must fail")
	}
	if !strings.Contains(err.Error(), "carries no jwk") {
		t.Errorf("the refusal must name the missing jwk, got: %v", err)
	}
	if strings.Contains(err.Error(), "set KeySource") {
		t.Errorf("the refusal must stop telling an opted-in caller to opt in: %v", err)
	}
}

// TestKeySourceHeaderNeedsAProof pins the pairing. A key read off a token
// binds to nothing by itself, so the combination that would accept a forgery
// is refused at the door and never reaches a signature check.
func TestKeySourceHeaderNeedsAProof(t *testing.T) {
	v := loadVector(t, "mldsa87")
	_, err := VerifyCredentialJWT(v.IdentityCredentialJws, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceHeader, Now: fixedNow,
	})
	if err == nil {
		t.Fatal("KeySourceHeader with no ProofPackage must be refused")
	}
	if !strings.Contains(err.Error(), "ProofPackage") {
		t.Errorf("the refusal must name what is missing, got: %v", err)
	}
}

// TestForgedCredentialFailsEveryWay walks the forgery through all three key
// sources, because the one that reads the key off the token is the one an
// attacker would aim for.
func TestForgedCredentialFailsEveryWay(t *testing.T) {
	v := loadVector(t, "mldsa87")
	forger := seededKey(t, crypto.KeyTypeMlDSA87)
	forged := forgeCredential(t, forger)

	for name, opts := range map[string]VerifyOptions{
		"pinned to the real key": {KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: v.PublicKeyHex, Now: fixedNow},
		"nothing pinned":         {KeyType: crypto.KeyTypeMlDSA87, Now: fixedNow},
		"key read off the token": {KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceHeader, Now: fixedNow},
		"key read off the token, bound to a block another member signed": {
			KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceHeader,
			ProofPackage: signedProof(t, "chain-1", otherSeededKey(t, crypto.KeyTypeMlDSA87)), Now: fixedNow,
		},
	} {
		if _, err := VerifyCredentialJWT(forged, opts); err == nil {
			t.Errorf("a forged credential verified with %s", name)
		}
	}
}

// forgeCredential mints a token naming a chain the signer does not run and
// publishes the key it was signed with, the shape a self-asserted key takes.
// forgeCredential mints a complete credential naming a chain the key does not
// run. Every field a verifier reads is in order, so the key binding is the
// only thing left that can refuse it.
func forgeCredential(t *testing.T, key crypto.ULKey) string {
	t.Helper()
	return mintCredential(t, key, AlgMLDSA87, akpHeaderJwk(t, key), "chain-1")
}

// TestHeaderJwkRefusesPrivateMembers pins the agreement with a stock library,
// which refuses a jwk carrying secret material outright. Each shape drops the
// members it has no field for, so without this check a private member would
// pass here and fail there.
func TestHeaderJwkRefusesPrivateMembers(t *testing.T) {
	v := loadVector(t, "mldsa87")
	akp, err := NewAkpJwk(crypto.KeyTypeMlDSA87, v.PublicKeyHex)
	if err != nil {
		t.Fatalf("NewAkpJwk: %v", err)
	}
	for name, raw := range map[string]string{
		"AKP with priv": `{"kty":"AKP","alg":"ML-DSA-87","pub":"` + akp.Pub + `","priv":"AAAA"}`,
		"OKP with d":    `{"kty":"OKP","crv":"Ed25519","x":"AAAA","d":"AAAA"}`,
		"EC with d":     `{"kty":"EC","crv":"secp256k1","x":"AAAA","y":"AAAA","d":"AAAA"}`,
		"oct with k":    `{"kty":"oct","k":"AAAA"}`,
	} {
		var h HeaderJwk
		if err := json.Unmarshal([]byte(raw), &h); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}
