package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// KeyFingerprint names a public key by the SHA-256 of its raw bytes, 64 hex
// characters. It is the key's handle wherever carrying the key itself would be
// too large: an ML-DSA-87 public key is 2,592 bytes, so an identity that
// appends the key runs to 5,184 hex characters and travels in every block,
// vote and log line.
//
// It hashes the decoded bytes, so a key fingerprints the same whatever case the
// hex arrives in. Hashing the hex text would make uppercase and lowercase
// spellings of one key two different identities.
func KeyFingerprint(publicKeyHex string) (string, error) {
	key, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return "", fmt.Errorf("public key is not hex: %w", err)
	}
	if len(key) == 0 {
		return "", fmt.Errorf("public key is empty")
	}
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:]), nil
}

// FingerprintLength is the character count of a KeyFingerprint, used to split
// an instance id back into its chain id and fingerprint.
const FingerprintLength = sha256.Size * 2

// InstanceId composes a council signing identity: a chain id followed by the
// fingerprint of the signing key. It is the one place the two are joined, so
// the split in SplitInstanceId always matches.
func InstanceId(blockchainId, publicKeyHex string) (string, error) {
	fingerprint, err := KeyFingerprint(publicKeyHex)
	if err != nil {
		return "", err
	}
	return blockchainId + fingerprint, nil
}

// SplitInstanceId returns the fingerprint an instance id carries for the given
// chain. It reports false unless the id belongs to that chain and its suffix is
// exactly one fingerprint long, so an id carrying a whole public key, the format
// this one replaced, is refused here and never reaches a comparison.
func SplitInstanceId(blockchainId, instanceId string) (string, bool) {
	if !strings.HasPrefix(instanceId, blockchainId) {
		return "", false
	}
	fingerprint := instanceId[len(blockchainId):]
	if len(fingerprint) != FingerprintLength {
		return "", false
	}
	return fingerprint, true
}
