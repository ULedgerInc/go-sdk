//go:build go1.27

// This file needs crypto/mldsa, new in Go 1.27, so a build tag keeps the
// module's floor where it was: go-jose itself builds on Go 1.24, and this SDK
// is public, so its floor is every consumer's floor. The tag means an older
// toolchain skips these cases in silence, so run the suite on Go 1.27 or
// later for the conformance they pin.

package credential

import (
	"crypto/mldsa"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// stockAlgs are the algorithms go-jose will parse here. ES256K is absent
// because go-jose has none: it binds ES256 to P-256, and RFC 9964 covers only
// the ML-DSA family, so a secp256k1 token is refused before verification.
var stockAlgs = []jose.SignatureAlgorithm{jose.MLDSA87, jose.EdDSA}

// TestStockJoseVerifiesOurCredentials is the point of carrying the key in the
// header: a third party verifies a ULedger credential with a stock JOSE
// library and no ULedger code. Nothing in this test touches this SDK's own
// parsing or crypto, and the key comes from the token itself.
func TestStockJoseVerifiesOurCredentials(t *testing.T) {
	for _, name := range []string{"mldsa87", "ed25519"} {
		v := loadVector(t, name)
		sig, err := jose.ParseSigned(v.IdentityCredentialJws, stockAlgs)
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
	v := loadVector(t, "mldsa87")
	sig, err := jose.ParseSigned(v.IdentityCredentialJws, stockAlgs)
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
	v := loadVector(t, "secp256k1")
	algs := append(stockAlgs, jose.ES256)
	if _, err := jose.ParseSigned(v.IdentityCredentialJws, algs); err == nil {
		t.Error("go-jose gained ES256K support; widen stockAlgs and the claim it pins")
	}
}
