package credential

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
)

// KeySource says where VerifyCredentialJWT may take the signing key from.
type KeySource int

const (
	// KeySourcePinned takes the key from SignerPublicKeyHex alone, and is the
	// zero value so a caller gets it by default. A token carrying a different
	// key in its header fails, because the signature is checked against the
	// pinned key.
	KeySourcePinned KeySource = iota
	// KeySourceHeader takes the key the token carries, and requires
	// ProofPackage with it. That key is self-asserted: anyone can sign a
	// payload naming any issuer and publish the key they signed it with, so
	// on its own it shows only that the token signs itself, and a revocation
	// check made with it is equally self-asserted. ProofPackage is what binds
	// it to the block signer of the issuing chain, so the two travel
	// together and an empty ProofPackage is refused.
	KeySourceHeader
	// KeySourceKeySet looks the key up in KeySet by the token's kid, which is
	// how a compact token is verified. Anyone can serve a key set, so
	// ProofPackage is required here for the same reason as above.
	KeySourceKeySet
)

type VerifyOptions struct {
	KeyType crypto.KeyType
	// SignerPublicKeyHex pins the signing key. Leaving it empty needs
	// KeySource set to one of the other sources, or verification fails closed.
	SignerPublicKeyHex string
	KeySource          KeySource
	// KeySet is what KeySourceKeySet reads, as Client.FetchKeySet returns it.
	KeySet *JwkSet
	// ProofPackage, if set, cross-checks the issuer key against the proof
	// block's proposer key, so on multi-node councils it only passes when
	// the referenced block was proposed by the issuing node; it fails closed
	// otherwise. The block must carry the key its instance id fingerprints
	// and that key's signature over the block hash, so a package assembled
	// from two string fields is refused.
	ProofPackage  *transaction.TxInclusionProofPackage
	StatusListJWS string
	Now           time.Time
}

// VerifyCredentialJWT verifies a ULedger verifiable credential JWT entirely
// offline: tamper-evident under operator honesty. The signer key is pinned by
// the caller, self-sourced from the JWS header or looked up in a key set;
// passing a ProofPackage additionally cross-checks the issuer key against the block
// signer the proof was served with, and requires that block to be signed by
// the key it names. That refuses a package built by hand. A forger still signs
// their own block with the key they are claiming, so run
// audit.VerifyTxInclusionProof on the package first: it ties the package to a
// chain, and until the chain license names the instance key it is the
// strongest binding a holder of the token alone can make.
func VerifyCredentialJWT(token string, opts VerifyOptions) (*CredentialPayload, error) {
	header, _, _, _, err := ParseCompactJWS(token)
	if err != nil {
		return nil, err
	}
	if _, err := AlgForKeyType(opts.KeyType); err != nil {
		return nil, err
	}
	// Reading the key out of the token is opt-in. Taking it silently would
	// turn every unpinned call into one that accepts any token carrying its
	// own key, which is a forgery an attacker mints for themselves.
	// A key read off the token binds to nothing by itself, so the proof that
	// ties it to the chain is required beside it.
	if opts.KeySource == KeySourceHeader && opts.ProofPackage == nil {
		return nil, fmt.Errorf("KeySourceHeader needs a ProofPackage to bind the token's key to its chain")
	}
	if opts.KeySource == KeySourceKeySet && opts.ProofPackage == nil {
		return nil, fmt.Errorf("KeySourceKeySet needs a ProofPackage to bind the served key to its chain")
	}
	signerKey := opts.SignerPublicKeyHex
	if signerKey == "" && opts.KeySource == KeySourceHeader {
		// Say which of the two things went wrong. A token minted before the
		// header carried a key has no jwk at all, and telling that caller to
		// opt in names a step they already took.
		if header.Jwk == nil {
			return nil, fmt.Errorf("this token carries no jwk to take a signer key from: pin SignerPublicKeyHex")
		}
		fromHeader, err := header.Jwk.PublicKeyHex()
		if err != nil {
			return nil, fmt.Errorf("signer key from the jws header: %w", err)
		}
		signerKey = fromHeader
	}
	if signerKey == "" && opts.KeySource == KeySourceKeySet {
		if opts.KeySet == nil {
			return nil, fmt.Errorf("KeySourceKeySet needs a KeySet")
		}
		fromSet, err := opts.KeySet.PublicKeyHex(header.Kid)
		if err != nil {
			return nil, fmt.Errorf("signer key from the key set: %w", err)
		}
		signerKey = fromSet
	}
	if signerKey == "" {
		return nil, fmt.Errorf("no signer public key available: pin SignerPublicKeyHex, or set KeySource to KeySourceHeader to trust the self-asserted key the token carries, or KeySourceKeySet to look it up")
	}

	payloadJSON, err := VerifyJWS(token, opts.KeyType, signerKey)
	if err != nil {
		return nil, err
	}

	// The block names its signer by fingerprint, so the issuer binding is checked
	// by hashing the key the credential already carries.
	if opts.ProofPackage != nil {
		b := opts.ProofPackage.Block
		if b == nil {
			return nil, fmt.Errorf("issuer key does not match block signer key")
		}
		fingerprint, ok := crypto.SplitInstanceId(b.BlockchainId, b.InstanceId)
		if !ok {
			return nil, fmt.Errorf("issuer key does not match block signer key")
		}
		issuerFingerprint, err := crypto.KeyFingerprint(signerKey)
		if err != nil {
			return nil, fmt.Errorf("issuer key: %w", err)
		}
		if issuerFingerprint != fingerprint {
			return nil, fmt.Errorf("issuer key does not match block signer key")
		}
		// Without this the comparison above weighs two fields a caller filled
		// in, so a key taken off the token would bind to a block nobody wrote.
		if err := b.VerifyNodeSignature(); err != nil {
			return nil, fmt.Errorf("proof block: %w", err)
		}
	}

	var cred CredentialPayload
	if err := json.Unmarshal(payloadJSON, &cred); err != nil {
		return nil, fmt.Errorf("invalid credential payload: %w", err)
	}

	if opts.ProofPackage != nil {
		expectedIss := "did:ulnet:" + opts.ProofPackage.Block.BlockchainId
		if cred.Iss != expectedIss {
			return nil, fmt.Errorf("issuer mismatch: got %q want %q", cred.Iss, expectedIss)
		}
	}

	if len(cred.Context) == 0 || cred.Context[0] != ContextCredentialsV2 {
		return nil, fmt.Errorf("unexpected credential context")
	}
	if !slices.Contains(cred.Type, TypeVerifiableCredential) {
		return nil, fmt.Errorf("unexpected credential type")
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if now.Unix() < cred.Iat || now.Unix() > cred.Exp {
		return nil, fmt.Errorf("credential not valid at %s", now.UTC().Format(time.RFC3339))
	}

	if opts.StatusListJWS != "" {
		if cred.CredentialStatus == nil {
			return nil, fmt.Errorf("credential has no status entry")
		}
		statusPayloadJSON, err := VerifyJWS(opts.StatusListJWS, opts.KeyType, signerKey)
		if err != nil {
			return nil, fmt.Errorf("status list jws: %w", err)
		}
		var statusCred CredentialPayload
		if err := json.Unmarshal(statusPayloadJSON, &statusCred); err != nil {
			return nil, fmt.Errorf("invalid status list payload: %w", err)
		}
		if now.Unix() < statusCred.Iat {
			return nil, fmt.Errorf("status list not yet valid")
		}
		if now.Unix() > statusCred.Exp {
			return nil, fmt.Errorf("status list expired")
		}
		if statusCred.Id != cred.CredentialStatus.StatusListCredential {
			return nil, fmt.Errorf("status list does not match credential status entry")
		}
		bits, err := DecodeList(statusCred.CredentialSubject.EncodedList)
		if err != nil {
			return nil, fmt.Errorf("status list decode: %w", err)
		}
		index, err := strconv.ParseUint(cred.CredentialStatus.StatusListIndex, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid status list index: %w", err)
		}
		revoked, err := GetBit(bits, index)
		if err != nil {
			return nil, err
		}
		if revoked {
			return nil, fmt.Errorf("credential revoked")
		}
	}

	return &cred, nil
}
