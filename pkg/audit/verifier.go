package audit

import (
	"bytes"
	"fmt"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
)

// VerifyTxInclusionProof mirrors node's internal/audit.VerifyTxInclusionProof:
// given a proof package served by GetTransactionProof, it checks, entirely
// offline, that the proof covers expectedTxId, that the block belongs to
// expectedBlockchainId, that the inclusion proof binds to the block's
// declared merkle root, that the merkle root and block hash bindings match
// the block's declared hashing strategy, and that the block's node signature
// verifies against the package's signer key, which must hash to the fingerprint
// the block's InstanceId carries.
func VerifyTxInclusionProof(pkg *transaction.TxInclusionProofPackage, expectedTxId string, keyType crypto.KeyType, expectedBlockchainId string) error {
	if pkg == nil || pkg.Proof == nil || pkg.Block == nil {
		return fmt.Errorf("incomplete proof package")
	}
	if pkg.Proof.TxId != expectedTxId {
		return fmt.Errorf("transaction id mismatch: got %q want %q", pkg.Proof.TxId, expectedTxId)
	}
	b := pkg.Block

	if b.BlockchainId != expectedBlockchainId {
		return fmt.Errorf("blockchain id mismatch: got %q want %q", b.BlockchainId, expectedBlockchainId)
	}

	if err := transaction.VerifyTxInclusion(pkg.Proof, b.ProofMerkleRoot); err != nil {
		return fmt.Errorf("inclusion: %w", err)
	}

	strat, err := crypto.ParseHashingStrategy(b.HashingStrategy)
	if err != nil {
		return fmt.Errorf("hashing strategy: %w", err)
	}

	rawRoot, err := crypto.HexToBytes(b.ProofMerkleRoot)
	if err != nil {
		return fmt.Errorf("proof merkle root decode: %w", err)
	}
	merkleRootBytes, err := crypto.HexToBytes(b.MerkleRoot)
	if err != nil {
		return fmt.Errorf("block merkle root decode: %w", err)
	}
	if !bytes.Equal(crypto.Hash(rawRoot, strat), merkleRootBytes) {
		return fmt.Errorf("merkle root binding mismatch")
	}

	hashBytes, err := crypto.HexToBytes(b.Hash)
	if err != nil {
		return fmt.Errorf("block hash decode: %w", err)
	}
	if !bytes.Equal(crypto.Hash(b.GetHashData(), strat), hashBytes) {
		return fmt.Errorf("block hash mismatch")
	}

	// The instance id carries a fingerprint, so the signer key travels in the
	// package. Hashing it back to the fingerprint is what stops a package from
	// naming one signer and supplying another's key.
	//
	// The comparison is exact. A council seats one spelling of a fingerprint, so
	// accepting another here would report a block as valid under an identity the
	// chain would refuse.
	fingerprint, ok := crypto.SplitInstanceId(b.BlockchainId, b.InstanceId)
	if !ok {
		return fmt.Errorf("block instance id missing signer fingerprint")
	}
	signerKey := pkg.SignerPublicKey
	if signerKey == "" {
		return fmt.Errorf("proof package missing signer public key")
	}
	claimed, err := crypto.KeyFingerprint(signerKey)
	if err != nil {
		return fmt.Errorf("signer public key: %w", err)
	}
	if claimed != fingerprint {
		return fmt.Errorf("signer key does not match the block's instance id")
	}
	sig, err := crypto.HexToBytes(b.NodeSignature)
	if err != nil {
		return fmt.Errorf("node signature decode: %w", err)
	}
	valid, err := crypto.IsSignatureValid(crypto.DomainBlock, signerKey, []byte(b.Hash), sig, keyType)
	if err != nil {
		return fmt.Errorf("node signature verify: %w", err)
	}
	if !valid {
		return fmt.Errorf("node signature invalid")
	}
	return nil
}
