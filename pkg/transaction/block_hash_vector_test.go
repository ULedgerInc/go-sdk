package transaction

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
)

func txWithId(id string) *ULTransaction {
	tx := &ULTransaction{}
	tx.TransactionId = id
	return tx
}

func blockHash(b UL_Block, strategy crypto.UL_HashingStrategy) string {
	return hex.EncodeToString(crypto.Hash(b.GetHashData(), strategy))
}

func vectorBlock(height uint64, txIds ...string) UL_Block {
	txs := make([]*ULTransaction, len(txIds))
	for i, id := range txIds {
		txs[i] = txWithId(id)
	}
	return UL_Block{
		Version:           "2.0.0",
		NodeVersion:       "abc1234",
		BlockchainId:      "chain-1",
		PreviousBlockHash: "aa",
		Timestamp:         time.Date(2026, 12, 31, 10, 0, 0, 123456789, time.UTC),
		Height:            height,
		MerkleRoot:        "bb",
		Transactions:      txs,
		ProofSystem:       BlockProofSystemStark,
		SignatureRoot:     "5151",
	}
}

func ordinaryVectorBlock() UL_Block {
	b := vectorBlock(7, "01", "02")
	b.CrossReferences = []BlockCrossReference{{BlockHash: "c1"}, {BlockHash: "c2"}}
	b.StateRoot = "5252"
	b.ActiveRulesDigest = "5353"
	return b
}

const crossReferenceVectorHash = "782beca61a533b046d8d5ade6644b150f576e230dd1d6bb52e8839749fdc330fdaa153a6df993b14daadc2f6562782fde19e65018893b5360bebafafeb356125"

const crossReferenceVectorJSON = `{"blockchainId":"chain-1","previousBlockHash":"aa","timestamp":"2026-12-31T10:00:00.123456789Z","crossReferences":[{"blockchainId":"chain-a","blockHash":"c1","height":5,"merkleRoot":"d1"},{"blockchainId":"chain-b","blockHash":"c1","height":1099511627776,"merkleRoot":"d2"}],"version":"2.0.0","nodeVersion":"abc1234","height":7,"transactions":[{"transactionId":"01"},{"transactionId":"02"}],"merkleRoot":"bb","signatureRoot":"5151","stateRoot":"5252","activeRulesDigest":"5353","proofSystem":"stark"}`

func crossReferenceVectorBlock() UL_Block {
	b := ordinaryVectorBlock()
	b.CrossReferences = []BlockCrossReference{
		{BlockHash: "c1", BlockchainId: "chain-a", Height: 5, MerkleRoot: "d1"},
		{BlockHash: "c1", BlockchainId: "chain-b", Height: 1 << 40, MerkleRoot: "d2"},
	}
	return b
}

func checkpointVectorBlock() UL_Block {
	b := vectorBlock(8, "03")
	b.Checkpoint = &BlockCheckpoint{Epoch: 3, RootOfRoots: []string{"r1", "r2"}, RosterGenesisIds: []string{"g1", "g2"}}
	return b
}

func TestBlockHashGoldenVector(t *testing.T) {
	cases := []struct {
		name     string
		block    UL_Block
		preimage string
		hash     string
	}{
		{
			name:     "ordinary",
			block:    ordinaryVectorBlock(),
			preimage: "7c00000000000000057c322e302e307c00000000000000077c616263313233347c00000000000000077c636861696e2d317c00000000000000027c61617c00000000000000077c00000000000000027c62627c00000000000000027c30317c7c00000000000000027c30327c00000000000000027c7c00000000000000027c63317c00000000000000007c7c00000000000000007c00000000000000007c7c7c00000000000000027c63327c00000000000000007c7c00000000000000007c00000000000000007c7c7c70726f6f6653797374656d7c737461726b7c7369676e6174757265526f6f747c7c00000000000000047c353135317c7374617465526f6f747c7c00000000000000047c353235327c61637469766552756c65737c7c00000000000000047c353335337c7369676e65727c7c00000000000000007c7c00000000000000007c7c00000000000000057c756e7365747c74696d657374616d707c000000006b3627a0075bcd15",
			hash:     "de87cdbe5dc31361e519dee4a7be4637a4d86c60a5df85176d9e76e9026d058d79e72995bc5f5a98620944951dcc7c5438d9c8b835d8969d17b0e05453ea6e92",
		},
		{
			name:     "cross-references",
			block:    crossReferenceVectorBlock(),
			preimage: "7c00000000000000057c322e302e307c00000000000000077c616263313233347c00000000000000077c636861696e2d317c00000000000000027c61617c00000000000000077c00000000000000027c62627c00000000000000027c30317c7c00000000000000027c30327c00000000000000027c7c00000000000000027c63317c00000000000000077c636861696e2d617c00000000000000057c00000000000000027c64317c7c00000000000000027c63317c00000000000000077c636861696e2d627c00000100000000007c00000000000000027c64327c7c70726f6f6653797374656d7c737461726b7c7369676e6174757265526f6f747c7c00000000000000047c353135317c7374617465526f6f747c7c00000000000000047c353235327c61637469766552756c65737c7c00000000000000047c353335337c7369676e65727c7c00000000000000007c7c00000000000000007c7c00000000000000057c756e7365747c74696d657374616d707c000000006b3627a0075bcd15",
			hash:     crossReferenceVectorHash,
		},
		{
			name:     "checkpoint",
			block:    checkpointVectorBlock(),
			preimage: "7c00000000000000057c322e302e307c00000000000000077c616263313233347c00000000000000077c636861696e2d317c00000000000000027c61617c00000000000000087c00000000000000027c62627c00000000000000027c30337c00000000000000007c7c636865636b706f696e747c00000000000000037c00000000000000027c72317c00000000000000027c723200000000000000027c00000000000000027c67317c00000000000000027c67327c70726f6f6653797374656d7c737461726b7c7369676e6174757265526f6f747c7c00000000000000047c353135317c7374617465526f6f747c7c00000000000000007c7c61637469766552756c65737c7c00000000000000007c7c7369676e65727c7c00000000000000007c7c00000000000000007c7c00000000000000057c756e7365747c74696d657374616d707c000000006b3627a0075bcd15",
			hash:     "56addb23bd8223bc638ca74fdfa7760bcf1add49ebbe1f9e5e1d404f9099c5d289a9d17d54b33fa42086bd2fa0b988a7f9a8825ae5668e511a01407648db6bfd",
		},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(c.block.GetHashData()); got != c.preimage {
			t.Errorf("%s preimage:\n got %s\nwant %s", c.name, got, c.preimage)
		}
		if got := blockHash(c.block, crypto.HASH_SHA3_512); got != c.hash {
			t.Errorf("%s hash:\n got %s\nwant %s", c.name, got, c.hash)
		}
	}
}

func TestBlockHashCoversTheNewHeaderFields(t *testing.T) {
	original := blockHash(ordinaryVectorBlock(), crypto.HASH_SHA3_512)
	changes := []struct {
		name string
		set  func(*UL_Block, string)
	}{
		{"SignatureRoot", func(b *UL_Block, v string) { b.SignatureRoot = v }},
		{"StateRoot", func(b *UL_Block, v string) { b.StateRoot = v }},
		{"ActiveRulesDigest", func(b *UL_Block, v string) { b.ActiveRulesDigest = v }},
	}
	for _, c := range changes {
		for _, value := range []string{"5454", ""} {
			changed := ordinaryVectorBlock()
			c.set(&changed, value)
			if blockHash(changed, crypto.HASH_SHA3_512) == original {
				t.Errorf("setting %s to %q left the block hash unchanged", c.name, value)
			}
		}
	}
}

func TestBlockHashBindsCrossReferenceStatementFields(t *testing.T) {
	original := blockHash(crossReferenceVectorBlock(), crypto.HASH_SHA3_512)
	changes := []struct {
		name string
		set  func(*BlockCrossReference)
	}{
		{"BlockchainId", func(r *BlockCrossReference) { r.BlockchainId = "chain-c" }},
		{"Height", func(r *BlockCrossReference) { r.Height++ }},
		{"MerkleRoot", func(r *BlockCrossReference) { r.MerkleRoot = "d3" }},
	}
	for _, c := range changes {
		for i := range crossReferenceVectorBlock().CrossReferences {
			changed := crossReferenceVectorBlock()
			c.set(&changed.CrossReferences[i])
			if blockHash(changed, crypto.HASH_SHA3_512) == original {
				t.Errorf("changing %s of cross-reference %d left the block hash unchanged", c.name, i)
			}
		}
	}
}

func TestBlockHashOfTheNodeCrossReferenceJSON(t *testing.T) {
	var b UL_Block
	if err := json.Unmarshal([]byte(crossReferenceVectorJSON), &b); err != nil {
		t.Fatalf("decode literal: %v", err)
	}
	if got := blockHash(b, crypto.HASH_SHA3_512); got != crossReferenceVectorHash {
		t.Fatalf("the node's block JSON hashes to\n got %s\nwant %s", got, crossReferenceVectorHash)
	}
}

func TestBlockHeaderFieldsSurviveJSON(t *testing.T) {
	original := ordinaryVectorBlock()
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var decoded UL_Block
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.SignatureRoot != original.SignatureRoot || decoded.StateRoot != original.StateRoot || decoded.ActiveRulesDigest != original.ActiveRulesDigest {
		t.Fatalf("header fields lost: got %q, %q, %q", decoded.SignatureRoot, decoded.StateRoot, decoded.ActiveRulesDigest)
	}
	if got, want := blockHash(decoded, crypto.HASH_SHA3_512), blockHash(original, crypto.HASH_SHA3_512); got != want {
		t.Fatalf("hash changed through JSON:\n got %s\nwant %s", got, want)
	}

	raw, err = json.Marshal(UL_Block{})
	if err != nil {
		t.Fatalf("encode empty: %v", err)
	}
	for _, key := range []string{`"signatureRoot":""`, `"stateRoot":""`, `"activeRulesDigest":""`} {
		if !bytes.Contains(raw, []byte(key)) {
			t.Errorf("empty block JSON lacks %s", key)
		}
	}
}

type n2Strategy string

func (s n2Strategy) hashing(t *testing.T) crypto.UL_HashingStrategy {
	t.Helper()
	switch s {
	case "sha256":
		return crypto.HASH_SHA256
	case "sha3-256":
		return crypto.HASH_SHA3_256
	case "sha3-512":
		return crypto.HASH_SHA3_512
	}
	t.Fatalf("unknown corpus strategy %q", string(s))
	return 0
}

type n2Corpus struct {
	Seed   uint64 `json:"seed"`
	Blocks []struct {
		Note              string   `json:"note"`
		Version           string   `json:"version"`
		NodeVersion       string   `json:"nodeVersion"`
		BlockchainId      string   `json:"blockchainId"`
		PreviousBlockHash string   `json:"previousBlockHash"`
		Height            uint64   `json:"height"`
		MerkleRoot        string   `json:"merkleRoot"`
		TxIds             []string `json:"txIds"`
		XrefHashes        []string `json:"xrefHashes"`
		Checkpoint        *struct {
			Epoch       uint64   `json:"epoch"`
			RootOfRoots []string `json:"rootOfRoots"`
			Roster      []string `json:"roster"`
		} `json:"checkpoint"`
		SignatureRoot     string     `json:"signatureRoot"`
		StateRoot         string     `json:"stateRoot"`
		ActiveRulesDigest string     `json:"activeRulesDigest"`
		Timestamp         time.Time  `json:"timestamp"`
		Strategy          n2Strategy `json:"strategy"`
		Preimage          string     `json:"preimage"`
		Hash              string     `json:"hash"`
	} `json:"blocks"`
	SignatureRoots []struct {
		Signatures []string   `json:"signatures"`
		Strategy   n2Strategy `json:"strategy"`
		TreeRoot   string     `json:"treeRoot"`
		Root       string     `json:"root"`
	} `json:"signatureRoots"`
	ActiveRules []struct {
		Rules []struct {
			Rule   string `json:"rule"`
			Height uint64 `json:"height"`
		} `json:"rules"`
		Height   uint64     `json:"height"`
		Strategy n2Strategy `json:"strategy"`
		Digest   string     `json:"digest"`
	} `json:"activeRules"`
}

func loadN2Corpus(t *testing.T) n2Corpus {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "n2_corpus.json"))
	if err != nil {
		t.Fatalf("open corpus: %v", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c n2Corpus
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("decode corpus: %v", err)
	}
	if len(c.Blocks) == 0 || len(c.SignatureRoots) == 0 || len(c.ActiveRules) == 0 {
		t.Fatalf("corpus has an empty list: blocks %d, signatureRoots %d, activeRules %d",
			len(c.Blocks), len(c.SignatureRoots), len(c.ActiveRules))
	}
	return c
}

func TestBlockHashMatchesTheCorpus(t *testing.T) {
	corpus := loadN2Corpus(t)
	for i, c := range corpus.Blocks {
		b := UL_Block{
			Version:           c.Version,
			NodeVersion:       c.NodeVersion,
			BlockchainId:      c.BlockchainId,
			PreviousBlockHash: c.PreviousBlockHash,
			Timestamp:         c.Timestamp,
			Height:            c.Height,
			MerkleRoot:        c.MerkleRoot,
			ProofSystem:       BlockProofSystemStark,
			SignatureRoot:     c.SignatureRoot,
			StateRoot:         c.StateRoot,
			ActiveRulesDigest: c.ActiveRulesDigest,
		}
		for _, id := range c.TxIds {
			b.Transactions = append(b.Transactions, txWithId(id))
		}
		for _, h := range c.XrefHashes {
			b.CrossReferences = append(b.CrossReferences, BlockCrossReference{BlockHash: h})
		}
		if c.Checkpoint != nil {
			b.Checkpoint = &BlockCheckpoint{Epoch: c.Checkpoint.Epoch, RootOfRoots: c.Checkpoint.RootOfRoots, RosterGenesisIds: c.Checkpoint.Roster}
		}
		if got := hex.EncodeToString(b.GetHashData()); got != c.Preimage {
			t.Errorf("blocks case %d (%s) preimage:\n got %s\nwant %s", i, c.Note, got, c.Preimage)
			continue
		}
		if got := blockHash(b, c.Strategy.hashing(t)); got != c.Hash {
			t.Errorf("blocks case %d (%s) hash:\n got %s\nwant %s", i, c.Note, got, c.Hash)
		}
	}
}

func TestBlockHashCoversTimestamp(t *testing.T) {
	hashAt := func(timestamp string) string {
		var b UL_Block
		if err := json.Unmarshal([]byte(`{"timestamp":"`+timestamp+`"}`), &b); err != nil {
			t.Fatalf("decode a block stamped %s: %v", timestamp, err)
		}
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("encode a block stamped %s: %v", timestamp, err)
		}
		var again UL_Block
		if err := json.Unmarshal(raw, &again); err != nil {
			t.Fatalf("decode the encoded block: %v", err)
		}
		if !bytes.Equal(again.GetHashData(), b.GetHashData()) {
			t.Errorf("a block stamped %s hashes differently after JSON", timestamp)
		}
		return blockHash(b, crypto.HASH_SHA3_512)
	}
	original := hashAt("2026-12-31T10:00:00Z")
	for _, other := range []string{"2026-12-31T10:00:01Z", "2026-12-31T10:00:00.000000001Z", "0001-01-01T00:00:00Z"} {
		if hashAt(other) == original {
			t.Errorf("a block stamped %s has the hash of one stamped 2026-12-31T10:00:00Z", other)
		}
	}
	if hashAt("2026-12-31T11:00:00+01:00") != original {
		t.Error("the same instant in another time zone changed the block hash")
	}
}
