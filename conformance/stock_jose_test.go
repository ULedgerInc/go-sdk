// Package conformance verifies a ULedger credential with a stock JOSE library
// and no ULedger code at all. It is a module of its own because go-jose binds
// the standard library's crypto/mldsa, which arrived in Go 1.27: keeping it
// here leaves the SDK's own floor where its consumers can reach it, and the
// test runs unconditionally. A build tag would skip it in silence on an older
// toolchain. Run it with `cd conformance && go test ./...`.
package conformance

import (
	"crypto/mldsa"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// vectorsDir holds the golden vectors the node and both SDKs share. They are
// read from the parent module by path. Importing anything of ULedger's would
// weaken the claim these tests make.
const vectorsDir = "../pkg/credential/testdata/golden"

// stockAlgs are the algorithms go-jose will parse here. ES256K is absent
// because go-jose has none: it binds ES256 to P-256, and RFC 9964 covers only
// the ML-DSA family, so a secp256k1 token is refused before verification.
var stockAlgs = []jose.SignatureAlgorithm{jose.MLDSA87, jose.EdDSA}

func loadCredential(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorsDir, name+".json"))
	if err != nil {
		t.Fatalf("golden vector %s missing (copy from node repo): %v", name, err)
	}
	var v struct {
		IdentityCredentialJws string `json:"identityCredentialJws"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v.IdentityCredentialJws
}

// TestStockJoseVerifiesOurCredentials is the point of carrying the key in the
// header: a third party verifies a ULedger credential with a stock JOSE
// library and no ULedger code. Nothing in this test touches this SDK's own
// parsing or crypto, and the key comes from the token itself.
func TestStockJoseVerifiesOurCredentials(t *testing.T) {
	for _, name := range []string{"mldsa87", "ed25519"} {
		token := loadCredential(t, name)
		sig, err := jose.ParseSigned(token, stockAlgs)
		if err != nil {
			t.Fatalf("%s: a stock library must parse our credential: %v", name, err)
		}
		jwk := sig.Signatures[0].Header.JSONWebKey
		if jwk == nil {
			t.Fatalf("%s: a stock library must find the key in the header", name)
		}
		if _, err := sig.Verify(jwk.Key); err != nil {
			t.Errorf("%s: verifying with the header key: %v", name, err)
		}
	}
}

// TestStockJoseReadsOurAkpJwk pins that the AKP JWK is conformant in the way
// that matters: a stock library decodes it into a real ML-DSA-87 public key of
// the FIPS 204 length, which is a stronger result than it merely parsing.
func TestStockJoseReadsOurAkpJwk(t *testing.T) {
	sig, err := jose.ParseSigned(loadCredential(t, "mldsa87"), stockAlgs)
	if err != nil {
		t.Fatalf("ParseSigned: %v", err)
	}
	key := sig.Signatures[0].Header.JSONWebKey.Key
	pub, ok := key.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("a stock library decoded our AKP jwk as %T, want *mldsa.PublicKey", key)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		t.Errorf("parameters = %v, want ML-DSA-87", pub.Parameters())
	}
	if len(pub.Bytes()) != mldsa.MLDSA87PublicKeySize {
		t.Errorf("public key is %d bytes, want %d", len(pub.Bytes()), mldsa.MLDSA87PublicKeySize)
	}
}

// TestStockJoseRefusesES256K records the limit of the claim above. go-jose
// registers no ES256K, so a secp256k1 credential needs this SDK to verify it.
// A chain created today runs ML-DSA-87, so the gap closes as chains turn over;
// it is pinned here so the next reader meets it in the suite.
func TestStockJoseRefusesES256K(t *testing.T) {
	algs := append(stockAlgs, jose.ES256)
	if _, err := jose.ParseSigned(loadCredential(t, "secp256k1"), algs); err == nil {
		t.Error("go-jose gained ES256K support; widen stockAlgs and the claim it pins")
	}
}
