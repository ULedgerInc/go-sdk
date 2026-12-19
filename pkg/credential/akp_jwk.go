package credential

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
)

// AkpKty names the RFC 9964 AKP key type, which carries a key whose algorithm
// alone fixes its parameters. ML-DSA has no curve and no coordinates, and
// transaction.PublicKeyJwk always writes "crv", so an AKP key published
// through that type would carry an empty curve and fail conformance. Hence its
// own type here.
const AkpKty = "AKP"

// mlDsa87PublicKeySize is the FIPS 204 public key length for ML-DSA-87, which
// RFC 9964 pins for the "pub" member. A key of another length is refused
// before it reaches a verifier.
const mlDsa87PublicKeySize = 2592

// AkpJwk is the "jwk" JWS header parameter for an AKP key: the key type, the
// algorithm that fixes its parameters, and the public key. RFC 9964 requires
// "pub" and bars "priv" from a public key, so this type holds no private
// member that could carry one.
type AkpJwk struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Pub string `json:"pub"`
}

// PublicKeyHex returns the key an AKP JWK carries, in the hex form the rest of
// this SDK passes keys around as. It checks the length here so a short or long
// "pub" is refused at the edge, where the error still names the JWK.
func (a *AkpJwk) PublicKeyHex() (string, error) {
	if a.Kty != AkpKty {
		return "", fmt.Errorf("jwk kty is %q, want %q", a.Kty, AkpKty)
	}
	// An AKP key names its algorithm in the JWK, and a stock JOSE library
	// keys off that member. Reading the key without checking it would let a
	// JWK claiming ML-DSA-65 pass here while a stock library rejects it, so
	// the two verifiers would disagree about the same bytes.
	if a.Alg != AlgMLDSA87 {
		return "", fmt.Errorf("jwk alg is %q, want %q", a.Alg, AlgMLDSA87)
	}
	raw, err := base64.RawURLEncoding.DecodeString(a.Pub)
	if err != nil {
		return "", fmt.Errorf("invalid AKP pub encoding: %w", err)
	}
	if len(raw) != mlDsa87PublicKeySize {
		return "", fmt.Errorf("invalid ML-DSA-87 public key length %d, want %d", len(raw), mlDsa87PublicKeySize)
	}
	// Uppercase, the form every other public key hex in this SDK takes, so a
	// key pulled out of a header compares equal to one read off a node.
	return crypto.BytesToHex(raw), nil
}

// NewAkpJwk encodes a public key as an AKP JWK. Only a key type whose
// parameters its algorithm fixes belongs in this shape; a curve key is refused
// because its coordinates have nowhere to go here.
func NewAkpJwk(kt crypto.KeyType, publicKeyHex string) (*AkpJwk, error) {
	if kt != crypto.KeyTypeMlDSA87 {
		return nil, fmt.Errorf("key type %d has no AKP representation", kt)
	}
	raw, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid public key hex: %w", err)
	}
	if len(raw) != mlDsa87PublicKeySize {
		return nil, fmt.Errorf("invalid ML-DSA-87 public key length %d, want %d", len(raw), mlDsa87PublicKeySize)
	}
	alg, err := AlgForKeyType(kt)
	if err != nil {
		return nil, err
	}
	return &AkpJwk{Kty: AkpKty, Alg: alg, Pub: base64.RawURLEncoding.EncodeToString(raw)}, nil
}
