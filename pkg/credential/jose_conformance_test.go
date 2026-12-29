package credential

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
)

// refusedToken is a token with a valid signature whose header a stock JOSE
// library refuses, so the header alone can be the reason to turn it away.
type refusedToken struct {
	Name  string `json:"name"`
	Token string `json:"token"`
}

type conformanceVector struct {
	PublicKeyHex         string         `json:"publicKeyHex"`
	ChainId              string         `json:"chainId"`
	CompactCredentialJws string         `json:"compactCredentialJws"`
	KeySet               JwkSet         `json:"keySet"`
	Refused              []refusedToken `json:"refused"`
}

func loadConformance(t *testing.T) conformanceVector {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "golden", "jose_conformance.json"))
	if err != nil {
		t.Fatalf("conformance vectors missing (copy from node repo): %v", err)
	}
	var v conformanceVector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The key is pinned, so the signature passes and the header screen is all that
// can refuse these.
func TestVerifyRefusesHeadersAStockLibraryRefuses(t *testing.T) {
	v := loadConformance(t)
	if len(v.Refused) == 0 {
		t.Fatal("the vectors hold no refused tokens")
	}
	for _, c := range v.Refused {
		t.Run(c.Name, func(t *testing.T) {
			if _, err := VerifyJWS(c.Token, crypto.KeyTypeMlDSA87, v.PublicKeyHex); err == nil {
				t.Error("accepted a token a stock JOSE library refuses")
			}
		})
	}
}

// RFC 7515 has a verifier ignore a member it does not know, so the screen must
// leave those tokens alone.
func TestHeaderScreenIgnoresAnUnknownMember(t *testing.T) {
	if err := screenJOSEHeader([]byte(`{"alg":"ML-DSA-87","typ":"vc+jwt","extra":{"alg":1}}`)); err != nil {
		t.Errorf("an unknown member must be ignored: %v", err)
	}
}

func TestVerifyCompactCredentialPinned(t *testing.T) {
	v := loadConformance(t)
	if _, err := VerifyCredentialJWT(v.CompactCredentialJws, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, SignerPublicKeyHex: v.PublicKeyHex, Now: fixedNow,
	}); err != nil {
		t.Errorf("a held key must verify a compact credential: %v", err)
	}
}

// compactToken mints a compact credential for chain-1 with the key given, along
// with the kid naming that key.
func compactToken(t *testing.T, key crypto.ULKey) (token, kid string) {
	t.Helper()
	fingerprint, err := crypto.KeyFingerprint(key.GetPublicKeyHex(true))
	if err != nil {
		t.Fatalf("KeyFingerprint: %v", err)
	}
	kid = ChainIssuer("chain-1") + kidFingerprintMarker + fingerprint
	return mintCredentialWithHeader(t, key, Header{Alg: AlgMLDSA87, Typ: TypVCJWT, Kid: kid}, "chain-1"), kid
}

func servedSet(t *testing.T, kid string, key crypto.ULKey) *JwkSet {
	t.Helper()
	return &JwkSet{Keys: []PublishedJwk{{AkpJwk: *akpHeaderJwk(t, key).Akp, Kid: kid, Use: "sig"}}}
}

// The set travels through FetchKeySet, so this covers the lookup a holder of
// nothing but a compact token and a node address makes.
func TestVerifyCompactCredentialFromAFetchedKeySet(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	token, kid := compactToken(t, key)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/identity/credentials/keys/chain-1" {
			http.Error(w, "blockchain not found on this node", http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(servedSet(t, kid, key))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, false)
	set, err := client.FetchKeySet("chain-1")
	if err != nil {
		t.Fatalf("FetchKeySet: %v", err)
	}
	if _, err := VerifyCredentialJWT(token, VerifyOptions{
		KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceKeySet, KeySet: set,
		ProofPackage: signedProof(t, "chain-1", key), StatusListJWS: mintStatusList(t, key, AlgMLDSA87), Now: fixedNow,
	}); err != nil {
		t.Errorf("a compact credential must verify from the served key: %v", err)
	}

	if _, err := client.FetchKeySet("no-such-chain"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("an unknown chain must surface the node's status, got: %v", err)
	}
}

func TestVerifyCompactCredentialRefusals(t *testing.T) {
	key := seededKey(t, crypto.KeyTypeMlDSA87)
	other := otherSeededKey(t, crypto.KeyTypeMlDSA87)
	token, kid := compactToken(t, key)
	_, otherKid := compactToken(t, other)
	proof := signedProof(t, "chain-1", key)

	for name, c := range map[string]struct {
		set   *JwkSet
		proof *transaction.TxInclusionProofPackage
		want  string
	}{
		"another key under the token's kid": {servedSet(t, kid, other), proof, "has fingerprint"},
		"kid the set does not hold":         {servedSet(t, otherKid, other), proof, "holds no key with kid"},
		"no key set":                        {nil, proof, "needs a KeySet"},
		"no proof":                          {servedSet(t, kid, key), nil, "needs a ProofPackage"},
		"proof signed by another member":    {servedSet(t, kid, key), signedProof(t, "chain-1", other), "does not match block signer"},
	} {
		_, err := VerifyCredentialJWT(token, VerifyOptions{
			KeyType: crypto.KeyTypeMlDSA87, KeySource: KeySourceKeySet, KeySet: c.set, ProofPackage: c.proof, Now: fixedNow,
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want an error containing %q, got: %v", name, c.want, err)
		}
	}
}
