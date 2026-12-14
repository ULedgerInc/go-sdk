package crypto

import (
	"errors"
	"strings"
	"testing"
)

// TestPublicKeyLoadContract holds every backend to the same contract, so a
// caller does not have to know which key type it is holding to know what a
// load left behind. A verifier key is reused across wallets from the
// validation scratch pool, and the backends used to disagree: a rejected load
// dropped the key on one and kept the previous wallet's on the others.
func TestPublicKeyLoadContract(t *testing.T) {
	keyTypes := []KeyType{KeyTypeSecp256k1, KeyTypeED25519, KeyTypeMlDSA87, KeyTypeBLS12377}

	for _, keyType := range keyTypes {
		t.Run(keyType.String(), func(t *testing.T) {
			walletA, hexA, message, signatureA := loadContractWallet(t, keyType, "wallet-a")
			_, hexB, _, _ := loadContractWallet(t, keyType, "wallet-b")

			verifier, err := GetKeyByType(keyType, GetHasherByType(keyType))
			if err != nil {
				t.Fatalf("verifier key: %v", err)
			}
			if err := verifier.GeneratePublicKeyFromHex(false, hexA); err != nil {
				t.Fatalf("rejected a sound public key: %v", err)
			}
			if ok, err := verifier.VerifySignature(message, signatureA); err != nil || !ok {
				t.Fatalf("a loaded key cannot verify, ok=%v err=%v", ok, err)
			}

			// A sound load replaces whatever was there, which is what lets one
			// pooled verifier key serve wallet after wallet.
			if err := verifier.GeneratePublicKeyFromHex(false, hexB); err != nil {
				t.Fatalf("rejected a second sound public key: %v", err)
			}
			if ok, _ := verifier.VerifySignature(message, signatureA); ok {
				t.Fatal("verified the first wallet after loading the second")
			}

			for _, rejected := range rejectedPublicKeys(keyType) {
				if err := verifier.GeneratePublicKeyFromHex(false, hexA); err != nil {
					t.Fatalf("rejected a sound public key: %v", err)
				}
				if err := verifier.GeneratePublicKeyFromHex(false, rejected); err == nil {
					t.Fatalf("accepted %q", rejected)
				}
				if left := verifier.GetPublicKeyHex(false); left != "" {
					t.Fatalf("%q left a public key of %d chars", rejected, len(left))
				}
				if ok, err := verifier.VerifySignature(message, signatureA); ok || err == nil {
					t.Fatalf("%q left a key that verifies, ok=%v err=%v", rejected, ok, err)
				}
			}

			// Every sign path self-verifies, so a key cannot sign without its
			// public half. A rejected load takes that half with it, and signing
			// then names the missing key rather than blaming the self-check.
			if err := walletA.GeneratePublicKeyFromHex(false, "deadbeef"); err == nil {
				t.Fatal("accepted a public key of the wrong length")
			}
			if _, err := walletA.SignData(message); err == nil || errors.Is(err, errSignatureSelfCheck) {
				t.Fatalf("signing without a public key reported %v", err)
			}
		})
	}
}

// rejectedPublicKeys returns hex no backend may accept: the wrong length, and
// a string that is not hex at all, which pins that the key is cleared before
// the decode is attempted. gnark decodes the compressed point at infinity
// cleanly, so bls12377 has to turn it away by value.
func rejectedPublicKeys(keyType KeyType) []string {
	rejected := []string{"deadbeef", "zz"}
	if keyType == KeyTypeBLS12377 {
		rejected = append(rejected, "c0"+strings.Repeat("0", 94))
	}
	return rejected
}

func loadContractWallet(t *testing.T, keyType KeyType, seed string) (ULKey, string, []byte, []byte) {
	t.Helper()
	wallet, err := GetKeyByType(keyType, GetHasherByType(keyType))
	if err != nil {
		t.Fatalf("wallet key: %v", err)
	}
	if err := wallet.GenerateKeyFromSeed([]byte(seed)); err != nil {
		t.Fatalf("GenerateKeyFromSeed: %v", err)
	}
	message := []byte("digest")
	signature, err := wallet.SignData(message)
	if err != nil {
		t.Fatalf("SignData: %v", err)
	}
	return wallet, wallet.GetPublicKeyHex(false), message, signature
}
