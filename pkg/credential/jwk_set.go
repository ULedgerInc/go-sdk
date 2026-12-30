package credential

import (
	"fmt"
	"strings"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
)

// kidFingerprintMarker precedes the signing key's fingerprint in a kid, as in
// "did:ulnet:<chain>#node-<fingerprint>".
const kidFingerprintMarker = "#node-"

// PublishedJwk is a signing key as a node serves it, named by the kid its
// tokens carry.
type PublishedJwk struct {
	AkpJwk
	Kid string `json:"kid"`
	Use string `json:"use,omitempty"`
}

// JwkSet is the RFC 7517 JWK Set a node serves for one chain. A compact token
// names its key and leaves it out, so its verifier looks the key up here.
type JwkSet struct {
	Keys []PublishedJwk `json:"keys"`
}

// PublicKeyHex returns the key a kid names, in hex. The kid ends in the key's
// fingerprint, so a set that files another key under it is refused. The set
// says nothing about which chain the key belongs to: anyone can serve one.
func (s *JwkSet) PublicKeyHex(kid string) (string, error) {
	_, want, found := strings.Cut(kid, kidFingerprintMarker)
	if !found || want == "" {
		return "", fmt.Errorf("kid %q names no key fingerprint", kid)
	}
	for _, key := range s.Keys {
		if key.Kid != kid {
			continue
		}
		publicKeyHex, err := key.AkpJwk.PublicKeyHex()
		if err != nil {
			return "", err
		}
		fingerprint, err := crypto.KeyFingerprint(publicKeyHex)
		if err != nil {
			return "", err
		}
		if fingerprint != want {
			return "", fmt.Errorf("the key served under kid %q has fingerprint %q", kid, fingerprint)
		}
		return publicKeyHex, nil
	}
	return "", fmt.Errorf("the key set holds no key with kid %q", kid)
}
