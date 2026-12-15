package crypto

import (
	"crypto/sha256"
	"testing"
)

// TestMlDSA87PublicKeyFromHexClearsOnFailure pins what a rejected public key
// leaves behind. The load unmarshalled into the field, so a rejected hex
// stayed in place as an all-zero key and verify panicked on the nil tr pointer
// the zero value carries. Reaching the panic takes a well formed signature,
// which is why the cross-backend contract test does not catch it.
func TestMlDSA87PublicKeyFromHexClearsOnFailure(t *testing.T) {
	wallet := NewMLDSA87Key(sha256.New())
	if err := wallet.GenerateKeyFromSeed([]byte("mldsa87-load-seed")); err != nil {
		t.Fatalf("GenerateKeyFromSeed: %v", err)
	}
	walletHex := wallet.GetPublicKeyHex(true)
	digest := []byte("tx digest")
	signature, err := wallet.SignWithContext(DomainTransaction, digest)
	if err != nil {
		t.Fatalf("SignWithContext: %v", err)
	}

	verifier := NewMLDSA87Key(sha256.New())
	if err := verifier.GeneratePublicKeyFromHex(true, "deadbeef"); err == nil {
		t.Fatal("accepted a public key that is too short")
	}
	if left := verifier.GetPublicKeyHex(true); left != "" {
		t.Fatalf("a rejected load left a public key of %d chars", len(left))
	}
	if ok, err := verifier.VerifyWithContext(DomainTransaction, digest, signature); ok || err == nil {
		t.Fatalf("verified against a key that never loaded, ok=%v err=%v", ok, err)
	}

	// A rejected load must leave the key loadable rather than spent.
	if err := verifier.GeneratePublicKeyFromHex(true, walletHex); err != nil {
		t.Fatalf("rejected a sound public key after a failed load: %v", err)
	}
	if ok, err := verifier.VerifyWithContext(DomainTransaction, digest, signature); err != nil || !ok {
		t.Fatalf("a loaded key cannot verify, ok=%v err=%v", ok, err)
	}

	// A rejected reload drops the key it failed to replace.
	if err := verifier.GeneratePublicKeyFromHex(true, "deadbeef"); err == nil {
		t.Fatal("accepted a public key that is too short on reload")
	}
	if ok, err := verifier.VerifyWithContext(DomainTransaction, digest, signature); ok || err == nil {
		t.Fatalf("verified under the key the rejected reload replaced, ok=%v err=%v", ok, err)
	}

	// The clear runs before the hex is decoded, so a string that is not hex
	// drops the loaded key too.
	if err := verifier.GeneratePublicKeyFromHex(true, walletHex); err != nil {
		t.Fatalf("rejected a sound public key: %v", err)
	}
	if err := verifier.GeneratePublicKeyFromHex(true, "zz"); err == nil {
		t.Fatal("accepted a public key that is not hex")
	}
	if left := verifier.GetPublicKeyHex(true); left != "" {
		t.Fatalf("an undecodable load left a public key of %d chars", len(left))
	}
}
