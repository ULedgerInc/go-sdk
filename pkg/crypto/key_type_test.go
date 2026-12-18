package crypto

import (
	"encoding/json"
	"strings"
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

func TestUnmarshalKeyTypeNamesWhatANumberMeant(t *testing.T) {
	// The message carries the old meaning, so a reader editing an old file knows
	// which algorithm it held. The refusal above passes with or without that, so
	// the naming needs its own case to stay.
	for encoded, want := range map[string]string{
		`0`: "which named secp256k1 before",
		`1`: "which named mldsa87 before",
		`2`: "which named ed25519 before",
		`3`: "which named bls12377 before",
	} {
		var got KeyType
		err := json.Unmarshal([]byte(encoded), &got)
		if err == nil {
			t.Errorf("unmarshalling %s gave %d, want an error", encoded, got)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("unmarshalling %s: error %q, want it to carry %q", encoded, err, want)
		}
	}

	// A number the old numbering never used, and one that is not whole, have no
	// old name to give.
	for _, encoded := range []string{`4`, `-1`, `2.5`} {
		var got KeyType
		err := json.Unmarshal([]byte(encoded), &got)
		if err == nil {
			t.Errorf("unmarshalling %s gave %d, want an error", encoded, got)
			continue
		}
		if strings.Contains(err.Error(), "which named") {
			t.Errorf("unmarshalling %s: error %q names an old key type", encoded, err)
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

// TestBLS12377IsRetired pins the retirement. bls12377 has no JOSE algorithm, so a chain
// running it could never issue a credential, and the node has dropped it. A config naming
// it must fail at load. The old parser read a name outside the enum as secp256k1.
func TestBLS12377IsRetired(t *testing.T) {
	if got := ParseCryptoKeyType("bls12377"); got != KeyTypeUnset {
		t.Fatalf("ParseCryptoKeyType(%q) = %d, want KeyTypeUnset", "bls12377", got)
	}

	for _, keyType := range knownKeyTypes {
		if keyType.String() == "bls12377" {
			t.Fatalf("knownKeyTypes still offers bls12377")
		}
	}

	var decoded KeyType
	if err := json.Unmarshal([]byte(`"bls12377"`), &decoded); err == nil {
		t.Fatalf("unmarshalling %q succeeded as %d, want an error", "bls12377", decoded)
	}
}
