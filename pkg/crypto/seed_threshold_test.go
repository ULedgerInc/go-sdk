package crypto

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// The inputs every vector below is computed from, fixed literals so a vector
// keeps its meaning even if the constants around it are edited.
const (
	seedVectorSalt = "ul-kat-node-salt"
)

// The two seeds either side of the threshold. They differ by one byte, so the
// pair holds the comparison itself: the block-length seed is the longest the
// reader passes through untouched, and one byte more is the shortest it
// hashes.
var (
	seedVectorBlock = strings.Repeat("ul-kat-seed-byte", 4)
	seedVectorLong  = seedVectorBlock + "x"
)

// thresholdKeyVectors pins the keys derived either side of that threshold, and
// they are the same answers the node derives from the same seed and salt. A
// node and an SDK that disagree here compute different keys from one seed
// file, which breaks operator login against that node, so these have to move
// together or not at all. Editing a vector re-keys whatever derived under it.
var thresholdKeyVectors = []struct {
	name       string
	seed       string
	keyType    KeyType
	privateSum string
}{
	{"block", seedVectorBlock, KeyTypeSecp256k1, "4f2a2def0da0d41f221edbd63aa65d33437e9ad2daf7f93255b07d783e4db8d7"},
	{"block", seedVectorBlock, KeyTypeMlDSA87, "839f142867d0fb6d2dc6202a788b00f16ecf1375077535692982a780fd589a16"},
	{"block", seedVectorBlock, KeyTypeED25519, "1ef84c055a87974c9d0c4ee4ca038d6729874a5cbe55640ae244a6d25d32cfa3"},
	{"block", seedVectorBlock, KeyTypeBLS12377, "3098a4b9297fcf1d776a22c1bb2297f0e9241b16bf3a68d449d68874f1873f8f"},
	{"long", seedVectorLong, KeyTypeSecp256k1, "8845b6aa853df76c492674bd6a7b5ba7e51ce974f8f2fc8c4a3138fe71313776"},
	{"long", seedVectorLong, KeyTypeMlDSA87, "aead075a39799bc94a67a5b89a5416462d0fa468503bcb9425bfb8e73e546f3f"},
	{"long", seedVectorLong, KeyTypeED25519, "4c04923e23f78a550d49d6e20de5ea4269c7e6c2bda5bf85ddb3627d28cd7779"},
	{"long", seedVectorLong, KeyTypeBLS12377, "b1b17a9e7816fa4f8e44d737dce97be092b9fbd160e049caab65835ff02d1eff"},
}

func seedVectorKey(t *testing.T, keyType KeyType, seed string) ULKey {
	t.Helper()
	key, err := GetKeyByType(keyType, GetHasherByType(keyType))
	if err != nil {
		t.Fatalf("GetKeyByType: %v", err)
	}
	if err := key.RegenerateKeyFromSeed([]byte(seed), []byte(seedVectorSalt)); err != nil {
		t.Fatalf("RegenerateKeyFromSeed: %v", err)
	}
	return key
}

func TestDeriveKeysMatchesThresholdKnownAnswers(t *testing.T) {
	// Checked before the derivations so a re-sized seed reports itself rather
	// than surfacing as an opaque vector mismatch in the subtests.
	if len(seedVectorBlock) != sha1.BlockSize {
		t.Fatalf("the block seed is %d bytes, not the %d byte HMAC block", len(seedVectorBlock), sha1.BlockSize)
	}
	if len(seedVectorLong) != sha1.BlockSize+1 {
		t.Fatalf("the long seed is %d bytes, not one byte over the %d byte HMAC block", len(seedVectorLong), sha1.BlockSize)
	}

	for _, vector := range thresholdKeyVectors {
		t.Run(fmt.Sprintf("%s-%s", vector.name, vector.keyType), func(t *testing.T) {
			key := seedVectorKey(t, vector.keyType, vector.seed)

			sum := sha256.Sum256([]byte(key.GetPrivateKeyHex()))
			if got := hex.EncodeToString(sum[:]); got != vector.privateSum {
				t.Fatalf("a %d byte seed derives %s, the pinned vector is %s",
					len(vector.seed), got, vector.privateSum)
			}
		})
	}
}

// TestDeriveKeysKeepsLongSeedEntropy pins that a seed over the HMAC block
// reaches PBKDF2 carrying its own entropy. HMAC replaces a password longer
// than its 64 byte block with the SHA-1 digest of that password, so a long
// seed and that digest used to derive one and the same key: 160 bits was all
// that ever reached PBKDF2, whatever the caller passed in.
//
// The digest stands in for a collision here. Deriving the same key from a seed
// and from its own 20 byte digest shows the longer input was never read.
func TestDeriveKeysKeepsLongSeedEntropy(t *testing.T) {
	long := strings.Repeat("sdk-caller-passphrase-", 8)
	if !SeedIsHashedBeforeStretching([]byte(long)) {
		t.Fatalf("seed is %d bytes and does not exceed the %d byte HMAC block", len(long), SeedHashThreshold)
	}
	collapsed := sha1.Sum([]byte(long))

	for _, keyType := range []KeyType{KeyTypeSecp256k1, KeyTypeMlDSA87, KeyTypeED25519, KeyTypeBLS12377} {
		t.Run(keyType.String(), func(t *testing.T) {
			fromSeed := seedVectorKey(t, keyType, long)
			fromDigest := seedVectorKey(t, keyType, string(collapsed[:]))

			if got := fromSeed.GetPublicKeyHex(true); got == fromDigest.GetPublicKeyHex(true) {
				t.Fatalf("a %d byte seed and its SHA-1 digest both derive %s", len(long), got)
			}
		})
	}
}
