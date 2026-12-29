// These tests verify ULedger credentials with a stock JOSE library. They sit
// in the external test package and import nothing of ULedger's, because a
// third party holds none of our code either.
package credential_test

import (
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

var stockAlgs = []jose.SignatureAlgorithm{jose.MLDSA87}

func readVector(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "golden", name))
	if err != nil {
		t.Fatalf("golden vector %s missing (copy from node repo): %v", name, err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

type stockTokens struct {
	IdentityCredentialJws string `json:"identityCredentialJws"`
	StatusListCleanJws    string `json:"statusListCleanJws"`
	StatusListRevokedJws  string `json:"statusListRevokedJws"`
}

type stockConformance struct {
	PublicKeyHex         string             `json:"publicKeyHex"`
	CompactCredentialJws string             `json:"compactCredentialJws"`
	KeySet               jose.JSONWebKeySet `json:"keySet"`
	Refused              []struct {
		Name  string `json:"name"`
		Token string `json:"token"`
	} `json:"refused"`
}

// A full token carries its own key, so a third party verifies it from the
// token alone.
func TestStockJoseVerifiesFullTokens(t *testing.T) {
	var v stockTokens
	readVector(t, "mldsa87.json", &v)
	for name, token := range map[string]string{
		"credential":          v.IdentityCredentialJws,
		"clean status list":   v.StatusListCleanJws,
		"revoked status list": v.StatusListRevokedJws,
	} {
		sig, err := jose.ParseSigned(token, stockAlgs)
		if err != nil {
			t.Fatalf("%s: a stock library must parse it: %v", name, err)
		}
		jwk := sig.Signatures[0].Header.JSONWebKey
		if jwk == nil {
			t.Fatalf("%s: a stock library must find the key in the header", name)
		}
		pub, ok := jwk.Key.(*mldsa.PublicKey)
		if !ok || pub.Parameters() != mldsa.MLDSA87() {
			t.Fatalf("%s: a stock library decoded the key as %T, want an ML-DSA-87 key", name, jwk.Key)
		}
		if _, err := sig.Verify(jwk.Key); err != nil {
			t.Errorf("%s: verifying with the header key: %v", name, err)
		}
	}
}

// A compact token names its key and leaves it out. Handing the library the key
// set alone makes it select the key by kid, as a relying party's would.
func TestStockJoseVerifiesACompactTokenFromTheKeySet(t *testing.T) {
	var v stockConformance
	readVector(t, "jose_conformance.json", &v)
	sig, err := jose.ParseSigned(v.CompactCredentialJws, stockAlgs)
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}
	if sig.Signatures[0].Header.JSONWebKey != nil {
		t.Fatal("the compact credential carries its key, so it exercises no lookup")
	}
	if _, err := sig.Verify(&v.KeySet); err != nil {
		t.Errorf("verifying with the key set: %v", err)
	}
}

// The refused vectors are only worth sharing while a stock library does refuse
// them. A library that starts accepting one shows up here.
func TestStockJoseRefusesTheRefusedTokens(t *testing.T) {
	var v stockConformance
	readVector(t, "jose_conformance.json", &v)
	raw, err := hex.DecodeString(v.PublicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Refused) == 0 {
		t.Fatal("the vectors hold no refused tokens")
	}
	for _, c := range v.Refused {
		sig, err := jose.ParseSigned(c.Token, stockAlgs)
		if err == nil {
			_, err = sig.Verify(pub)
		}
		if err == nil {
			t.Errorf("%s: a stock library accepts it", c.Name)
		}
	}
}
