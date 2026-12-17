package crypto

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"hash"
	"slices"
	"strings"
)

type KeyType int

// KeyTypeUnset is the zero value, so a struct that never set its key type reads
// as unset. secp256k1 held that slot, which made an omitted field read as an
// explicit choice of secp256k1.
const (
	KeyTypeUnset KeyType = iota
	KeyTypeSecp256k1
	KeyTypeMlDSA87
	KeyTypeED25519
	KeyTypeBLS12377
)

// DEFAULT_KEY_TYPE is the key type a client signs with when it picks none. A
// name outside the enum parses to KeyTypeUnset, and the caller errors.
const DEFAULT_KEY_TYPE = KeyTypeSecp256k1

// knownKeyTypes holds the enum once, so the membership test and the name list
// all read the same list.
var knownKeyTypes = []KeyType{KeyTypeSecp256k1, KeyTypeMlDSA87, KeyTypeED25519, KeyTypeBLS12377}

// IsKnown reports whether k names a key type this build supports. An unset
// value, or one outside the enum, fails it.
func (k KeyType) IsKnown() bool {
	return slices.Contains(knownKeyTypes, k)
}

// KnownKeyTypeList returns the key types a chain may run, for a caller that
// needs them one by one.
func KnownKeyTypeList() []KeyType {
	return slices.Clone(knownKeyTypes)
}

// KnownKeyTypeNames lists the key types a chain may run, for the messages that
// offer the choice.
func KnownKeyTypeNames() string {
	names := make([]string, 0, len(knownKeyTypes))
	for _, keyType := range knownKeyTypes {
		names = append(names, keyType.String())
	}

	return strings.Join(names, ", ")
}

// legacyKeyTypeNames maps the numbers key types were written as before
// KeyTypeUnset took the zero slot. It names them in the error below and
// nowhere else: a number stays refused, and a reader editing an old file knows
// which algorithm it meant.
var legacyKeyTypeNames = map[int]string{0: "secp256k1", 1: "mldsa87", 2: "ed25519", 3: "bls12377"}

func numericKeyTypeError(value float64) error {
	number := int(value)
	if name, found := legacyKeyTypeNames[number]; found && float64(number) == value {
		return fmt.Errorf("a key type must be a name, got the number %v, which named %s before; write one of %s",
			value, name, KnownKeyTypeNames())
	}

	return fmt.Errorf("a key type must be a name, got the number %v; write one of %s", value, KnownKeyTypeNames())
}

func (k KeyType) String() string {
	switch k {
	case KeyTypeBLS12377:
		return "bls12377"
	case KeyTypeED25519:
		return "ed25519"
	case KeyTypeMlDSA87:
		return "mldsa87"
	case KeyTypeSecp256k1:
		return "secp256k1"
	case KeyTypeUnset:
		return "unset"
	default:
		return "unknown"
	}
}

// ParseCryptoKeyType returns KeyTypeUnset for a name outside the enum, so a
// typo and an omitted field both reach the caller. Both once returned
// secp256k1 and signed with it.
func ParseCryptoKeyType(key string) KeyType {
	switch strings.ToLower(key) {
	case KeyTypeBLS12377.String():
		return KeyTypeBLS12377
	case KeyTypeED25519.String():
		return KeyTypeED25519
	case KeyTypeMlDSA87.String():
		return KeyTypeMlDSA87
	case KeyTypeSecp256k1.String():
		return KeyTypeSecp256k1
	default:
		return KeyTypeUnset
	}
}

func (k KeyType) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.String())
}

func (k *KeyType) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	// A key type travels as its name. The numeric form is refused: the enum's
	// values each moved up one when KeyTypeUnset took the zero slot, so a number
	// written before that names a different algorithm than it did when it was
	// written, and reading it would pick that algorithm in silence.
	//
	// An unset key type decodes, because many records carry no key type and must
	// still round-trip. A name outside the enum is a garbled value and fails
	// here. Whether unset is allowed is the reader's decision, made
	// where the key type is used.
	switch value := v.(type) {
	case string:
		if value == "" || strings.EqualFold(value, KeyTypeUnset.String()) {
			*k = KeyTypeUnset
			return nil
		}
		keyType := ParseCryptoKeyType(value)
		if keyType == KeyTypeUnset {
			return fmt.Errorf("invalid key type %q", value)
		}
		*k = keyType
		return nil
	case float64:
		return numericKeyTypeError(value)
	default:
		return fmt.Errorf("invalid key type, got: %T", value)
	}
}

type ULKey interface {
	// Key management methods
	GetPublicKeyHex(compressed bool) string
	GetPrivateKeyHex() string
	// GeneratePublicKeyFromHex clears the stored public key before it reads the
	// hex, so a rejected load leaves none and a sound one replaces whatever was
	// there. Every backend owes this. Signing self-verifies, so a rejected load
	// leaves a key that holds a private key unable to sign until one loads.
	GeneratePublicKeyFromHex(compressed bool, hex string) error
	GeneratePrivateKeyFromHex(hex string) error
	GenerateKeyFromSeed(seed []byte) error
	RegenerateKeyFromSeed(seed []byte, salt []byte) error
	// Cryptographic operations
	// SignData and VerifySignature use the empty context and are reserved for
	// JWS; every protocol message signs and verifies under its SigningDomain.
	SignData(data []byte) ([]byte, error)
	VerifySignature(message []byte, signature []byte) (bool, error)
	SignWithContext(domain SigningDomain, data []byte) ([]byte, error)
	VerifyWithContext(domain SigningDomain, data, signature []byte) (bool, error)
	GetType() KeyType
}

func GetKeyByType(keyType KeyType, hasher hash.Hash) (ULKey, error) {
	switch keyType {
	case KeyTypeSecp256k1:
		return NewSecp256k1Key(hasher), nil
	case KeyTypeMlDSA87:
		return NewMLDSA87Key(hasher), nil
	case KeyTypeED25519:
		return NewED25519Key(hasher), nil
	case KeyTypeBLS12377:
		return NewBLS12377Key(hasher), nil
	default:
		return nil, fmt.Errorf("invalid key type: %d", keyType)
	}
}

// GetHasherByType returns the hasher wallet keys sign with; it must match the
// node's wallet-key hasher (crypto/sha256).
func GetHasherByType(keyType KeyType) hash.Hash {
	return sha256.New()
}
