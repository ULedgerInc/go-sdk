package credential

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
)

const (
	AlgES256K  = "ES256K"
	AlgEdDSA   = "EdDSA"
	AlgMLDSA87 = "ML-DSA-87"
	TypVCJWT   = "vc+jwt"
)

const (
	okpKty     = "OKP"
	ed25519Crv = "Ed25519"
)

// HeaderJwk carries the "jwk" JWS header parameter, which holds one of two
// shapes under a single field name: a curve key with coordinates, or an AKP
// key whose algorithm fixes its parameters. It keeps them as separate types
// and picks between them on "kty" when reading, so each key decodes as the
// shape its own kty names.
type HeaderJwk struct {
	Curve *transaction.PublicKeyJwk
	Akp   *AkpJwk
}

func (h HeaderJwk) MarshalJSON() ([]byte, error) {
	switch {
	case h.Akp != nil:
		return json.Marshal(h.Akp)
	case h.Curve != nil:
		return json.Marshal(h.Curve)
	default:
		return nil, fmt.Errorf("jwk holds no key")
	}
}

// privateJwkMembers are the JWK parameters that carry secret key material:
// "d" for a curve key, "priv" for an AKP key, "k" for a symmetric one and the
// RSA factors. A public jwk holds none of them, and a stock JOSE library
// refuses one that does, so this SDK refuses it too and the two agree on the
// same bytes.
var privateJwkMembers = []string{"d", "priv", "k", "p", "q", "dp", "dq", "qi"}

func (h *HeaderJwk) UnmarshalJSON(data []byte) error {
	var probe struct {
		Kty string `json:"kty"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return fmt.Errorf("invalid jwk: %w", err)
	}
	// Check before decoding, because each shape drops the members it has no
	// field for, so a private member would vanish silently.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return fmt.Errorf("invalid jwk: %w", err)
	}
	for _, member := range privateJwkMembers {
		if _, held := members[member]; held {
			return fmt.Errorf("jwk carries the private member %q", member)
		}
	}
	if probe.Kty == AkpKty {
		var akp AkpJwk
		if err := json.Unmarshal(data, &akp); err != nil {
			return fmt.Errorf("invalid AKP jwk: %w", err)
		}
		h.Akp, h.Curve = &akp, nil
		return nil
	}
	var curve transaction.PublicKeyJwk
	if err := json.Unmarshal(data, &curve); err != nil {
		return fmt.Errorf("invalid jwk: %w", err)
	}
	h.Curve, h.Akp = &curve, nil
	return nil
}

// PublicKeyHex returns the signing key the header carries, in hex. An AKP key
// and an Ed25519 key both hold their key whole, so each is read straight out.
// A secp256k1 JWK holds the two coordinates, which this SDK could reassemble
// as an uncompressed point and re-export compressed, and that is left
// unwritten because a secp256k1 chain pins its key anyway.
func (h *HeaderJwk) PublicKeyHex() (string, error) {
	if h.Akp != nil {
		return h.Akp.PublicKeyHex()
	}
	if h.Curve == nil {
		return "", fmt.Errorf("jwk holds no key")
	}
	if h.Curve.Kty != okpKty || h.Curve.Crv != ed25519Crv {
		return "", fmt.Errorf("a %q/%q jwk carries no key this SDK can read", h.Curve.Kty, h.Curve.Crv)
	}
	raw, err := base64.RawURLEncoding.DecodeString(h.Curve.X)
	if err != nil {
		return "", fmt.Errorf("invalid Ed25519 x encoding: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid Ed25519 public key length %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return crypto.BytesToHex(raw), nil
}

type Header struct {
	Alg string     `json:"alg"`
	Typ string     `json:"typ"`
	Kid string     `json:"kid,omitempty"`
	Jwk *HeaderJwk `json:"jwk,omitempty"`
}

func AlgForKeyType(kt crypto.KeyType) (string, error) {
	switch kt {
	case crypto.KeyTypeSecp256k1:
		return AlgES256K, nil
	case crypto.KeyTypeED25519:
		return AlgEdDSA, nil
	case crypto.KeyTypeMlDSA87:
		return AlgMLDSA87, nil
	default:
		return "", fmt.Errorf("unsupported key type %d", kt)
	}
}

func ParseCompactJWS(token string) (Header, []byte, []byte, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Header{}, nil, nil, nil, fmt.Errorf("not a compact jws")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Header{}, nil, nil, nil, fmt.Errorf("invalid jws header encoding: %w", err)
	}
	var header Header
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return Header{}, nil, nil, nil, fmt.Errorf("invalid jws header: %w", err)
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Header{}, nil, nil, nil, fmt.Errorf("invalid jws payload encoding: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Header{}, nil, nil, nil, fmt.Errorf("invalid jws signature encoding: %w", err)
	}
	return header, payloadJSON, sig, []byte(parts[0] + "." + parts[1]), nil
}

// VerifyJWS verifies a compact JWS entirely offline against a known signer
// key: tamper-evident under operator honesty, not a trust root by itself.
func VerifyJWS(token string, kt crypto.KeyType, publicKeyHex string) ([]byte, error) {
	expectedAlg, err := AlgForKeyType(kt)
	if err != nil {
		return nil, err
	}
	header, payloadJSON, sig, signingInput, err := ParseCompactJWS(token)
	if err != nil {
		return nil, err
	}
	if header.Alg != expectedAlg {
		return nil, fmt.Errorf("alg mismatch: token %q, expected %q", header.Alg, expectedAlg)
	}
	if header.Typ != TypVCJWT {
		return nil, fmt.Errorf("typ mismatch: token %q, expected %q", header.Typ, TypVCJWT)
	}
	key, err := crypto.GetKeyByType(kt, crypto.GetHasherByType(kt))
	if err != nil {
		return nil, err
	}
	if err := key.GeneratePublicKeyFromHex(true, publicKeyHex); err != nil {
		return nil, err
	}
	ok, err := key.VerifySignature(signingInput, sig)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("jws signature invalid")
	}
	return payloadJSON, nil
}
