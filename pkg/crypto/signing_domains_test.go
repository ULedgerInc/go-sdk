package crypto

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/secp256k1/fr"
)

var domainTestKeyTypes = []KeyType{KeyTypeSecp256k1, KeyTypeMlDSA87, KeyTypeED25519, KeyTypeBLS12377}

func newDomainTestKey(t *testing.T, kt KeyType) ULKey {
	t.Helper()
	key, err := GetKeyByType(kt, GetHasherByType(kt))
	if err != nil {
		t.Fatalf("GetKeyByType(%s): %v", kt, err)
	}
	return key
}

func deriveDomainTestKeys(t *testing.T, seed string) map[KeyType]ULKey {
	t.Helper()
	keys := make(map[KeyType]ULKey, len(domainTestKeyTypes))
	for _, kt := range domainTestKeyTypes {
		key := newDomainTestKey(t, kt)
		if err := key.RegenerateKeyFromSeed([]byte(seed), []byte("domain-test-salt")); err != nil {
			t.Fatalf("RegenerateKeyFromSeed(%s): %v", kt, err)
		}
		keys[kt] = key
	}
	return keys
}

func TestDomainSeparatedMessageDomainBounds(t *testing.T) {
	for _, d := range []SigningDomain{"", SigningDomain(strings.Repeat("d", 256))} {
		if _, err := DomainSeparatedMessage(d, []byte("m")); err == nil {
			t.Fatalf("accepted a %d-byte domain", len(d))
		}
	}
	longest := SigningDomain(strings.Repeat("d", 255))
	got, err := DomainSeparatedMessage(longest, []byte("m"))
	if err != nil {
		t.Fatalf("rejected a 255-byte domain: %v", err)
	}
	if got[8] != 255 || string(got[9:9+255]) != string(longest) || string(got[9+255:]) != "m" {
		t.Fatalf("255-byte domain encoded wrongly: % x", got[:10])
	}
}

func TestSignWithContextSeparatesDomains(t *testing.T) {
	keys := deriveDomainTestKeys(t, "domain-seed-a")
	msg := []byte("block hash")
	for _, kt := range domainTestKeyTypes {
		t.Run(kt.String(), func(t *testing.T) {
			key := keys[kt]
			for _, signed := range domainVectorDomainValues {
				sig, err := key.SignWithContext(signed.domain, msg)
				if err != nil {
					t.Fatalf("SignWithContext(%s): %v", signed.domain, err)
				}
				for _, other := range domainVectorDomainValues {
					ok, err := key.VerifyWithContext(other.domain, msg, sig)
					if err != nil {
						t.Fatalf("VerifyWithContext(%s): %v", other.domain, err)
					}
					if ok != (other.domain == signed.domain) {
						t.Fatalf("signed under %s, VerifyWithContext(%s) = %v", signed.domain, other.domain, ok)
					}
				}
				if ok, _ := key.VerifySignature(msg, sig); ok {
					t.Fatalf("signature under %s verified under the empty context", signed.domain)
				}
				if ok, _ := IsSignatureValid(signed.domain, key.GetPublicKeyHex(true), msg, sig, kt); !ok {
					t.Fatalf("IsSignatureValid(%s) rejected a signature made under it", signed.domain)
				}
			}

			rawSig, err := key.SignData(msg)
			if err != nil {
				t.Fatalf("SignData: %v", err)
			}
			for _, d := range domainVectorDomainValues {
				if ok, _ := key.VerifyWithContext(d.domain, msg, rawSig); ok {
					t.Fatalf("empty-context signature verified under %s", d.domain)
				}
				if ok, _ := IsSignatureValid(d.domain, key.GetPublicKeyHex(true), msg, rawSig, kt); ok {
					t.Fatalf("IsSignatureValid(%s) accepted an empty-context signature", d.domain)
				}
			}

			if _, err := key.SignWithContext("", msg); err == nil {
				t.Fatal("SignWithContext accepted the empty domain")
			}
			if _, err := key.SignWithContext(SigningDomain(strings.Repeat("d", 256)), msg); err == nil {
				t.Fatal("SignWithContext accepted a 256-byte domain")
			}
			sig, err := key.SignWithContext(DomainBlock, msg)
			if err != nil {
				t.Fatalf("SignWithContext: %v", err)
			}
			if ok, err := key.VerifyWithContext("", msg, sig); ok || err == nil {
				t.Fatalf("VerifyWithContext with the empty domain = (%v, %v), want (false, error)", ok, err)
			}
		})
	}
}

func TestSignRefusesMismatchedPublicKey(t *testing.T) {
	keysA := deriveDomainTestKeys(t, "domain-seed-a")
	keysB := deriveDomainTestKeys(t, "domain-seed-b")
	msg := []byte("checkpoint receipt")
	for _, kt := range domainTestKeyTypes {
		t.Run(kt.String(), func(t *testing.T) {
			// Loading a private key derives its own public half, so the two
			// can only be made to disagree by replacing the public half
			// afterwards. ed25519 and mldsa87 refuse that outright; the other
			// two allow it and then refuse to sign. Either way a key never
			// signs under halves that name different points.
			key := newDomainTestKey(t, kt)
			if err := key.GeneratePrivateKeyFromHex(keysA[kt].GetPrivateKeyHex()); err != nil {
				t.Fatalf("GeneratePrivateKeyFromHex: %v", err)
			}

			if err := key.GeneratePublicKeyFromHex(true, keysB[kt].GetPublicKeyHex(true)); err != nil {
				return
			}
			if sig, err := key.SignData(msg); !errors.Is(err, errSignatureSelfCheck) {
				t.Fatalf("SignData = (%x, %v), want the self-check error", sig, err)
			}
			if sig, err := key.SignWithContext(DomainCheckpointReceipt, msg); !errors.Is(err, errSignatureSelfCheck) {
				t.Fatalf("SignWithContext = (%x, %v), want the self-check error", sig, err)
			}
		})
	}
}

func TestPrivateKeyFromHexAloneCanSign(t *testing.T) {
	source := deriveDomainTestKeys(t, "domain-seed-a")
	msg := []byte("operator challenge")
	for _, kt := range domainTestKeyTypes {
		t.Run(kt.String(), func(t *testing.T) {
			key := newDomainTestKey(t, kt)
			if err := key.GeneratePrivateKeyFromHex(source[kt].GetPrivateKeyHex()); err != nil {
				t.Fatalf("GeneratePrivateKeyFromHex: %v", err)
			}
			if got, want := key.GetPublicKeyHex(true), source[kt].GetPublicKeyHex(true); got != want {
				t.Fatalf("derived public key %s, want %s", got, want)
			}
			sig, err := key.SignWithContext(DomainOperatorLogin, msg)
			if err != nil {
				t.Fatalf("SignWithContext: %v", err)
			}
			if ok, err := source[kt].VerifyWithContext(DomainOperatorLogin, msg, sig); err != nil || !ok {
				t.Fatalf("VerifyWithContext = (%v, %v), want (true, nil)", ok, err)
			}
			if _, err := key.SignData(msg); err != nil {
				t.Fatalf("SignData: %v", err)
			}
		})
	}
}

func TestED25519KeyFromHexRejectsWrongLength(t *testing.T) {
	for _, h := range []string{"ab", strings.Repeat("ab", 32), strings.Repeat("ab", 65)} {
		if err := NewED25519Key(nil).GeneratePrivateKeyFromHex(h); err == nil {
			t.Fatalf("accepted a %d-byte ed25519 private key", len(h)/2)
		}
	}
	for _, h := range []string{"", "ab", strings.Repeat("ab", 31), strings.Repeat("ab", 33)} {
		if err := NewED25519Key(nil).GeneratePublicKeyFromHex(true, h); err == nil {
			t.Fatalf("accepted a %d-byte ed25519 public key", len(h)/2)
		}
	}
}

func TestED25519VerifyShortPublicKeyDoesNotPanic(t *testing.T) {
	key := &ED25519Key{publicKey: []byte{0xab}}
	if ok, err := key.VerifySignature([]byte("m"), make([]byte, 64)); ok || err == nil {
		t.Fatalf("VerifySignature = (%v, %v), want (false, error)", ok, err)
	}
	if ok, err := key.VerifyWithContext(DomainBlock, []byte("m"), make([]byte, 64)); ok || err == nil {
		t.Fatalf("VerifyWithContext = (%v, %v), want (false, error)", ok, err)
	}
}

func TestRawSignatureCannotPoseAsDomainSignature(t *testing.T) {
	keys := deriveDomainTestKeys(t, "domain-seed-a")
	msg := []byte("checkpoint receipt")
	tagged, err := DomainSeparatedMessage(DomainCheckpointReceipt, msg)
	if err != nil {
		t.Fatalf("DomainSeparatedMessage: %v", err)
	}
	for _, kt := range domainTestKeyTypes {
		t.Run(kt.String(), func(t *testing.T) {
			key := keys[kt]
			rawSig, err := key.SignData(tagged)
			switch kt {
			case KeyTypeSecp256k1, KeyTypeBLS12377:
				if !errors.Is(err, errDomainTaggedRawMessage) {
					t.Fatalf("SignData(tagged) = (%x, %v), want the tagged-input error", rawSig, err)
				}
				if _, err := key.SignData([]byte(domainSeparationTag)); !errors.Is(err, errDomainTaggedRawMessage) {
					t.Fatalf("SignData(tag alone) = %v, want the tagged-input error", err)
				}
				sig, err := key.SignWithContext(DomainCheckpointReceipt, msg)
				if err != nil {
					t.Fatalf("SignWithContext: %v", err)
				}
				if ok, err := key.VerifyWithContext(DomainCheckpointReceipt, msg, sig); err != nil || !ok {
					t.Fatalf("VerifyWithContext = (%v, %v), want (true, nil)", ok, err)
				}
				if ok, err := key.VerifySignature(tagged, sig); ok || !errors.Is(err, errDomainTaggedRawMessage) {
					t.Fatalf("VerifySignature(tagged) = (%v, %v), want (false, tagged-input error)", ok, err)
				}
			default:
				if err != nil {
					t.Fatalf("SignData(tagged): %v", err)
				}
				if ok, _ := key.VerifyWithContext(DomainCheckpointReceipt, msg, rawSig); ok {
					t.Fatal("raw signature over the tagged bytes verified as a domain signature")
				}
			}
		})
	}
}

// TestPrivateKeyFromHexIgnoresLoadedPublicKey pins that the public half comes
// from the private key being loaded and not from whatever the key already
// held. Every backend used to keep a public key that was already present, so
// a key that had loaded an unrelated one ended up with halves that disagree.
func TestPrivateKeyFromHexIgnoresLoadedPublicKey(t *testing.T) {
	source := deriveDomainTestKeys(t, "domain-seed-a")
	other := deriveDomainTestKeys(t, "domain-seed-b")
	msg := []byte("operator challenge")

	for _, kt := range domainTestKeyTypes {
		t.Run(kt.String(), func(t *testing.T) {
			key := newDomainTestKey(t, kt)
			if err := key.GeneratePublicKeyFromHex(true, other[kt].GetPublicKeyHex(true)); err != nil {
				t.Fatalf("GeneratePublicKeyFromHex: %v", err)
			}
			if err := key.GeneratePrivateKeyFromHex(source[kt].GetPrivateKeyHex()); err != nil {
				t.Fatalf("GeneratePrivateKeyFromHex: %v", err)
			}

			if got, want := key.GetPublicKeyHex(true), source[kt].GetPublicKeyHex(true); got != want {
				t.Fatalf("the key publishes %s, want the public half of the key it loaded, %s", got, want)
			}

			// Signing checks its own output against the public half, so a pair
			// whose halves disagree cannot sign at all.
			if _, err := key.SignWithContext(DomainOperatorLogin, msg); err != nil {
				t.Fatalf("SignWithContext: %v", err)
			}
		})
	}
}

// TestMlDSA87PrivateKeyFromHexRefusesUnsignableBlob pins the section tr
// cannot reach: t0, the blob's tail, which signing consumes and nothing in the
// public key describes. A blob with a corrupt t0 must be refused at load
// rather than occupy the key and fail every signature afterwards.
func TestMlDSA87PrivateKeyFromHexRefusesUnsignableBlob(t *testing.T) {
	soundHex := deriveDomainTestKeys(t, "domain-seed-a")[KeyTypeMlDSA87].GetPrivateKeyHex()
	sound, err := HexToBytes(soundHex)
	if err != nil {
		t.Fatalf("HexToBytes: %v", err)
	}

	// t0 is the last 3328 bytes of the blob: 13 bits for each of 256
	// coefficients in each of the 8 polynomials.
	const t0Size = 13 * 256 * 8 / 8
	corrupt := make([]byte, len(sound))
	copy(corrupt, sound)
	for i := len(corrupt) - t0Size; i < len(corrupt); i++ {
		corrupt[i] = 0
	}

	key := newDomainTestKey(t, KeyTypeMlDSA87)
	if err := key.GeneratePrivateKeyFromHex(BytesToHex(corrupt)); err == nil {
		t.Fatalf("accepted a blob with a zeroed t0, publishing %s", key.GetPublicKeyHex(true))
	}

	if err := key.GeneratePrivateKeyFromHex(soundHex); err != nil {
		t.Fatalf("rejected a sound private key: %v", err)
	}
	if _, err := key.SignWithContext(DomainTransaction, []byte("tx digest")); err != nil {
		t.Fatalf("a sound key cannot sign: %v", err)
	}
}

// TestSecpPrivateKeyFromHexRejectsScalarOutOfRange pins the range the loader
// needs now that it multiplies the generator by the value it is given. Zero
// gives the point at infinity, and a value at or above the group order is
// reduced during multiplication, which would leave the stored scalar naming a
// different point than the public half.
func TestSecpPrivateKeyFromHexRejectsScalarOutOfRange(t *testing.T) {
	order := fr.Modulus()

	cases := map[string]string{
		"zero":        strings.Repeat("00", 32),
		"group order": fmt.Sprintf("%064x", order),
		"above order": fmt.Sprintf("%064x", new(big.Int).Add(order, big.NewInt(1))),
	}

	for name, privateKeyHex := range cases {
		t.Run(name, func(t *testing.T) {
			key := newDomainTestKey(t, KeyTypeSecp256k1)
			if err := key.GeneratePrivateKeyFromHex(privateKeyHex); err == nil {
				t.Fatalf("accepted a %s private key", name)
			}
		})
	}
}

// TestPrivateKeyFromHexRefusesSplicedBlob pins the half of the invariant that
// a self-consistent private key cannot reach. Three of the four encodings
// carry a field that is read verbatim rather than derived: ed25519 stores its
// public key after the seed, bls12377 stores its own in front of the scalar,
// and an ML-DSA blob carries tr, the hash of its public key, which signing
// binds. Splicing another key's copy of that field in is the only way to tell
// a backend that derives from one that copies, because a sound blob always
// agrees with itself. secp256k1 encodes the scalar alone and has nothing to
// splice.
//
// Every backend refuses such a blob at load, so the key never holds it. A
// backend that merely noticed later would be worse than it sounds: the bad
// blob would occupy the key, and the already-set guard would then refuse to
// load a sound one over it.
func TestPrivateKeyFromHexRefusesSplicedBlob(t *testing.T) {
	source := deriveDomainTestKeys(t, "domain-seed-a")
	other := deriveDomainTestKeys(t, "domain-seed-b")
	msg := []byte("tx digest")

	cases := []struct {
		keyType KeyType
		field   string
		// splice copies another key's copy of that field into this blob.
		splice func(mine, theirs []byte) []byte
	}{
		{KeyTypeED25519, "public key", func(mine, theirs []byte) []byte {
			spliced := make([]byte, len(mine))
			copy(spliced, mine)
			copy(spliced[ed25519.SeedSize:], theirs[ed25519.SeedSize:])
			return spliced
		}},
		{KeyTypeBLS12377, "public key", func(mine, theirs []byte) []byte {
			spliced := make([]byte, len(mine))
			copy(spliced, theirs)
			copy(spliced[sizePublicKey:], mine[sizePublicKey:])
			return spliced
		}},
		// tr sits at bytes 64..128 of an ML-DSA blob, after rho and key.
		{KeyTypeMlDSA87, "tr", func(mine, theirs []byte) []byte {
			spliced := make([]byte, len(mine))
			copy(spliced, mine)
			copy(spliced[64:128], theirs[64:128])
			return spliced
		}},
	}

	for _, c := range cases {
		t.Run(c.keyType.String(), func(t *testing.T) {
			mine, err := HexToBytes(source[c.keyType].GetPrivateKeyHex())
			if err != nil {
				t.Fatalf("decoding the private key: %v", err)
			}
			theirs, err := HexToBytes(other[c.keyType].GetPrivateKeyHex())
			if err != nil {
				t.Fatalf("decoding the other private key: %v", err)
			}

			key := newDomainTestKey(t, c.keyType)
			if err := key.GeneratePrivateKeyFromHex(BytesToHex(c.splice(mine, theirs))); err == nil {
				t.Fatalf("accepted a blob carrying another key's %s, publishing %s",
					c.field, key.GetPublicKeyHex(true))
			}

			// A refused blob must leave the key loadable, so a sound one still
			// goes in afterwards rather than meeting the already-set guard.
			if err := key.GeneratePrivateKeyFromHex(BytesToHex(mine)); err != nil {
				t.Fatalf("rejected a sound private key: %v", err)
			}
			if got, want := key.GetPublicKeyHex(true), source[c.keyType].GetPublicKeyHex(true); got != want {
				t.Fatalf("published %s, want %s", got, want)
			}
			if _, err := key.SignWithContext(DomainTransaction, msg); err != nil {
				t.Fatalf("a sound key cannot sign: %v", err)
			}
		})
	}
}
