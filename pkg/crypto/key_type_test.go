package crypto

import (
	"encoding/json"
	"testing"
)

func TestKeyTypeZeroValueIsUnset(t *testing.T) {
	var k KeyType

	if k != KeyTypeUnset {
		t.Fatalf("the zero value is %d, want KeyTypeUnset; a struct that never set its key type must not read as a usable one", k)
	}

	if got := KeyTypeUnset.String(); got != "unset" {
		t.Fatalf("KeyTypeUnset.String() = %q, want %q", got, "unset")
	}
}

func TestKeyTypeStringDoesNotFallBack(t *testing.T) {
	// A value outside the enum once printed as secp256k1, so a garbled key type
	// read back as secp256k1.
	if got := KeyType(99).String(); got != "unknown" {
		t.Fatalf("KeyType(99).String() = %q, want %q", got, "unknown")
	}
}

func TestParseCryptoKeyTypeRoundTripsEveryKnownName(t *testing.T) {
	for _, keyType := range knownKeyTypes {
		name := keyType.String()
		if got := ParseCryptoKeyType(name); got != keyType {
			t.Errorf("ParseCryptoKeyType(%q) = %d, want %d", name, got, keyType)
		}
	}
}

func TestParseCryptoKeyTypeRejectsUnknownName(t *testing.T) {
	// Every name outside the enum comes back unset. Falling back to the default
	// meant a typo and an empty field both signed with secp256k1.
	for _, name := range []string{"", " ", "bogus", "secp256k", "ES256K", "unset", "unknown"} {
		if got := ParseCryptoKeyType(name); got != KeyTypeUnset {
			t.Errorf("ParseCryptoKeyType(%q) = %d, want KeyTypeUnset", name, got)
		}
	}
}

func TestUnmarshalKeyTypeAcceptsEveryKnownName(t *testing.T) {
	for _, keyType := range knownKeyTypes {
		var got KeyType
		if err := json.Unmarshal([]byte(`"`+keyType.String()+`"`), &got); err != nil {
			t.Errorf("unmarshalling %q: %v", keyType.String(), err)
			continue
		}
		if got != keyType {
			t.Errorf("unmarshalling %q gave %d, want %d", keyType.String(), got, keyType)
		}
	}
}

func TestUnmarshalKeyTypeRejectsUnknown(t *testing.T) {
	for _, encoded := range []string{`"bogus"`, `"secp256k"`} {
		var got KeyType
		if err := json.Unmarshal([]byte(encoded), &got); err == nil {
			t.Errorf("unmarshalling %s gave %d, want an error", encoded, got)
		}
	}
}

func TestUnmarshalKeyTypeRejectsTheNumericForm(t *testing.T) {
	// Each enum value moved up one when KeyTypeUnset took the zero slot, so a
	// number written before that names a different algorithm now. The node
	// refuses the form for the same reason, and the two must agree: a wallet the
	// SDK signs is verified by the node under the key type it names.
	for _, encoded := range []string{`0`, `1`, `2`, `3`, `99`, `-1`} {
		var got KeyType
		if err := json.Unmarshal([]byte(encoded), &got); err == nil {
			t.Errorf("unmarshalling %s gave %d, want an error", encoded, got)
		}
	}
}

func TestUnmarshalKeyTypeRoundTripsUnset(t *testing.T) {
	for _, encoded := range []string{`""`, `"unset"`} {
		var got KeyType
		if err := json.Unmarshal([]byte(encoded), &got); err != nil {
			t.Errorf("unmarshalling %s: %v", encoded, err)
			continue
		}
		if got != KeyTypeUnset {
			t.Errorf("unmarshalling %s gave %d, want KeyTypeUnset", encoded, got)
		}
	}
}
