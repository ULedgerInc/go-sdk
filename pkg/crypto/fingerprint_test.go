package crypto

import (
	"strings"
	"testing"
)

// The hex text is hashed after decoding, so the two spellings of one key are
// one identity. Hashing the text would split them, and block fields arrive in
// both cases.
func TestKeyFingerprintIgnoresHexCase(t *testing.T) {
	lower := "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	upper := strings.ToUpper(lower)

	lowerPrint, err := KeyFingerprint(lower)
	if err != nil {
		t.Fatalf("lowercase: %v", err)
	}
	upperPrint, err := KeyFingerprint(upper)
	if err != nil {
		t.Fatalf("uppercase: %v", err)
	}
	if lowerPrint != upperPrint {
		t.Fatalf("case changed the fingerprint: %q vs %q", lowerPrint, upperPrint)
	}
}

func TestKeyFingerprintLength(t *testing.T) {
	print, err := KeyFingerprint("0a1b2c3d")
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if len(print) != FingerprintLength {
		t.Fatalf("got %d characters, want %d", len(print), FingerprintLength)
	}
}

func TestKeyFingerprintDistinguishesKeys(t *testing.T) {
	a, err := KeyFingerprint("0a1b2c3d")
	if err != nil {
		t.Fatalf("a: %v", err)
	}
	b, err := KeyFingerprint("0a1b2c3e")
	if err != nil {
		t.Fatalf("b: %v", err)
	}
	if a == b {
		t.Fatal("different keys share a fingerprint")
	}
}

func TestKeyFingerprintRefusesUnusableInput(t *testing.T) {
	for _, tc := range []struct{ name, in string }{
		{"empty", ""},
		{"not hex", "zz"},
		{"odd length", "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := KeyFingerprint(tc.in); err == nil {
				t.Fatalf("expected a refusal for %q", tc.in)
			}
		})
	}
}
