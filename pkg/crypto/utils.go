package crypto

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	DEFAULT_SALT = "uledger-deterministic-reader"
)

type deterministicReader struct {
	data   []byte
	offset int
}

// SeedHashThreshold is the block of the HMAC that the PBKDF2 below is built
// on. HMAC replaces any password longer than its block with the digest of
// that password, so this is the longest seed that reaches PBKDF2 as itself.
const SeedHashThreshold = sha1.BlockSize

// SeedIsHashedBeforeStretching reports whether NewDeterministicReader hashes
// this seed before stretching it, which is what moves the keys derived from
// it. A caller that warns about or refuses such a seed asks here rather than
// repeating the comparison, so the two cannot come to disagree about which
// seeds are affected.
func SeedIsHashedBeforeStretching(seed []byte) bool {
	return len(seed) > SeedHashThreshold
}

// NewDeterministicReader uses PBKDF2 to expand the seed into a longer sequence.
//
// A seed longer than the HMAC block is hashed to 256 bits first, so it reaches
// PBKDF2 as its SHA-256 digest instead of the SHA-1 digest HMAC would reduce it
// to. Without this a caller who passed a long passphrase got a key carrying 160
// bits however much entropy went in, and two seeds sharing a SHA-1 digest gave
// one key. A BIP-39 seed is 64 bytes whatever the passphrase, so a wallet
// generated from a mnemonic never took that path.
//
// A seed at or under the block is passed through untouched. HMAC does not
// collapse it, so there is nothing to repair, and hashing it anyway would move
// every key already derived from a seed of that length. The node derives its
// own keys through the same rule, so a seed over the block has to be hashed
// here too or the two sides compute different keys from one seed file.
func NewDeterministicReader(seed []byte, salt []byte) *deterministicReader {
	if SeedIsHashedBeforeStretching(seed) {
		digest := sha256.Sum256(seed)
		seed = digest[:]
	}

	dk := pbkdf2.Key(seed, salt, 4096, 64, sha1.New)
	return &deterministicReader{
		data:   dk,
		offset: 0,
	}
}

func NewDeterministicReaderHexSeed(seedHex string) (*deterministicReader, error) {
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		return nil, err
	}
	return &deterministicReader{
		data:   seed,
		offset: 0,
	}, nil
}

func (r *deterministicReader) Read(p []byte) (n int, err error) {
	if r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n = copy(p, r.data[r.offset:])
	r.offset += n
	return n, nil
}

func HexToBytes(h string) ([]byte, error) {
	data, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("unable to decode input string, %w", err)
	}

	return data, nil
}

func BytesToHex(b []byte) string {
	data := hex.EncodeToString(b)
	return strings.ToUpper(data)
}
