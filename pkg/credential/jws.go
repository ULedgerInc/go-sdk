package credential

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
)

const (
	AlgMLDSA87 = "ML-DSA-87"
	TypVCJWT   = "vc+jwt"
)

// HeaderJwk carries the "jwk" JWS header parameter. Every chain signs with
// ML-DSA-87, whose algorithm fixes its parameters, so an AKP key is the only
// shape it holds. It stays a type of its own because the private-member screen
// below reads the raw members before any shape decodes them.
type HeaderJwk struct {
	Akp *AkpJwk
}

func (h HeaderJwk) MarshalJSON() ([]byte, error) {
	if h.Akp == nil {
		return nil, fmt.Errorf("jwk holds no key")
	}
	return json.Marshal(h.Akp)
}

// privateJwkMembers are the JWK parameters that carry secret key material:
// "priv" for an AKP key, "d" for a curve key, "k" for a symmetric one and the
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
	members, err := screenMemberNames(data, akpMembers)
	if err != nil {
		return fmt.Errorf("invalid jwk: %w", err)
	}
	for _, member := range privateJwkMembers {
		if _, held := members[member]; held {
			return fmt.Errorf("jwk carries the private member %q", member)
		}
	}
	if probe.Kty != AkpKty {
		return fmt.Errorf("jwk carries kty %q, want %q", probe.Kty, AkpKty)
	}
	var akp AkpJwk
	if err := json.Unmarshal(data, &akp); err != nil {
		return fmt.Errorf("invalid AKP jwk: %w", err)
	}
	// A caller pinning its own key never reads this one, so it is checked
	// here, where a stock library refuses it whichever key verifies.
	if _, err := akp.PublicKeyHex(); err != nil {
		return err
	}
	h.Akp = &akp
	return nil
}

// PublicKeyHex returns the signing key the header carries, in hex. An AKP key
// holds its key whole in "pub", so it is read straight out.
func (h *HeaderJwk) PublicKeyHex() (string, error) {
	if h.Akp == nil {
		return "", fmt.Errorf("jwk holds no key")
	}
	return h.Akp.PublicKeyHex()
}

type Header struct {
	Alg string     `json:"alg"`
	Typ string     `json:"typ"`
	Kid string     `json:"kid,omitempty"`
	Jwk *HeaderJwk `json:"jwk,omitempty"`
}

func AlgForKeyType(kt crypto.KeyType) (string, error) {
	switch kt {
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
	if err := screenJOSEHeader(headerJSON); err != nil {
		return Header{}, nil, nil, nil, fmt.Errorf("invalid jws header: %w", err)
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
