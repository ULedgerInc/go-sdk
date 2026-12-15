package crypto

import (
	"bytes"
	"crypto/sha3"
	"fmt"
	"hash"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// An ML-DSA private key is rho(32) + key(32) + tr(64) + s1 + s2 + t0, so tr
// begins once the first 64 bytes are past. FIPS 204 defines tr as 64 bytes of
// SHAKE256 over the packed public key.
const (
	mldsa87TrOffset = 64
	mldsa87TrSize   = 64
)

// mldsa87LoadProbe is the message the loader signs to prove a blob can sign
// at all. It is a fixed internal string rather than caller data, so the
// signature it produces cannot stand in for a transaction or a credential,
// and it never leaves the loader.
var mldsa87LoadProbe = []byte("ul/mldsa87-load-probe")

type MLDSA87Key struct {
	privateKey *mldsa87.PrivateKey
	publicKey  *mldsa87.PublicKey
}

func NewMLDSA87Key(_ hash.Hash) *MLDSA87Key {
	return &MLDSA87Key{}
}

func (key *MLDSA87Key) GenerateKeyFromSeed(seed []byte) error {
	reader := NewDeterministicReader(seed, []byte(DEFAULT_SALT))
	publicKey, privateKey, err := mldsa87.GenerateKey(reader)
	if err != nil {
		return fmt.Errorf("unable to generate private key, %w", err)
	}
	key.publicKey = publicKey
	key.privateKey = privateKey
	return nil
}

func (key *MLDSA87Key) SignData(data []byte) ([]byte, error) {
	return key.sign(data, nil)
}

func (key *MLDSA87Key) VerifySignature(data []byte, signature []byte) (bool, error) {
	return key.verify(data, nil, signature)
}

func (key *MLDSA87Key) SignWithContext(domain SigningDomain, data []byte) ([]byte, error) {
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	return key.sign(data, []byte(domain))
}

func (key *MLDSA87Key) VerifyWithContext(domain SigningDomain, data, signature []byte) (bool, error) {
	if err := validateDomain(domain); err != nil {
		return false, err
	}
	return key.verify(data, []byte(domain), signature)
}

func (key *MLDSA87Key) sign(data, ctx []byte) ([]byte, error) {
	if key.privateKey == nil {
		return nil, fmt.Errorf("private key is not set")
	}

	sig := make([]byte, mldsa87.SignatureSize)
	err := mldsa87.SignTo(key.privateKey, data, ctx, true, sig)
	if err != nil {
		return nil, fmt.Errorf("unable to sign data, %w", err)
	}
	ok, err := key.verify(data, ctx, sig)
	if err != nil {
		return nil, fmt.Errorf("unable to check the signature, %w", err)
	}
	if !ok {
		return nil, errSignatureSelfCheck
	}
	return sig, nil
}

func (key *MLDSA87Key) verify(data, ctx, signature []byte) (bool, error) {
	if key.publicKey == nil {
		return false, fmt.Errorf("public key is not set")
	}
	return mldsa87.Verify(key.publicKey, data, ctx, signature), nil
}

func (key *MLDSA87Key) GetPublicKeyHex(compressed bool) string {
	if key.publicKey == nil {
		return ""
	}

	pubKeyBytes, err := key.publicKey.MarshalBinary()
	if err != nil {
		return ""
	}
	return BytesToHex(pubKeyBytes)
}

func (key *MLDSA87Key) GetPrivateKeyHex() string {
	if key.privateKey == nil {
		return ""
	}
	privKeyBytes, err := key.privateKey.MarshalBinary()
	if err != nil {
		return ""
	}
	return BytesToHex(privKeyBytes)
}

func (key *MLDSA87Key) GetType() KeyType {
	return KeyTypeMlDSA87
}

func (key *MLDSA87Key) GeneratePublicKeyFromHex(compressed bool, hex string) error {
	// Cleared before the hex is read so a rejected load holds nothing, and a
	// sound load replaces whatever was there.
	key.publicKey = nil

	pubKeyBytes, err := HexToBytes(hex)
	if err != nil {
		return fmt.Errorf("unable to convert hex to bytes, %w", err)
	}

	// Committed only once it has unmarshalled. Unmarshalling into the field
	// left a rejected load holding an all-zero key, which passes the nil guard
	// in verify and then panics in the ML-DSA verifier: the zero value carries
	// a nil tr pointer.
	publicKey := &mldsa87.PublicKey{}
	if err := publicKey.UnmarshalBinary(pubKeyBytes); err != nil {
		return fmt.Errorf("unable to unmarshal public key, %w", err)
	}

	key.publicKey = publicKey
	return nil
}

func (key *MLDSA87Key) GeneratePrivateKeyFromHex(hex string) error {
	if key.privateKey != nil {
		return fmt.Errorf("private key is already set")
	}

	privKeyBytes, err := HexToBytes(hex)
	if err != nil {
		return fmt.Errorf("unable to convert hex to bytes, %w", err)
	}

	// Both halves are committed only once the load has succeeded. Assigning
	// the private key first left a failed load holding an all-zero key, which
	// passes the nil guard in sign, beside whatever public key was already
	// there, and the guard above then made the key permanently unloadable.
	privateKey := &mldsa87.PrivateKey{}
	if err := privateKey.UnmarshalBinary(privKeyBytes); err != nil {
		return fmt.Errorf("unable to unmarshal private key, %w", err)
	}

	// The public half comes from the private one, never from a public key
	// loaded earlier, which would leave the two describing different keys.
	publicKey, ok := privateKey.Public().(*mldsa87.PublicKey)
	if !ok {
		return fmt.Errorf("private key did not yield an mldsa87 public key")
	}

	packed, err := publicKey.MarshalBinary()
	if err != nil {
		return fmt.Errorf("unable to marshal the public key, %w", err)
	}

	// tr is recomputed and the blob refused when the two disagree. Unpack reads
	// tr verbatim and Public() hands back a public key that shares it, while
	// signing binds it, so a blob carrying another key's tr would otherwise
	// load clean, publish the right public key, and produce signatures that
	// only a third party rebuilding the public key rejects. The packed public
	// key carries rho and t1 alone, so it survives such a splice intact and can
	// say what tr had to be. Refusing here rather than letting the signing
	// self-check catch it keeps a bad blob from occupying the key, which the
	// guard above would then refuse to load a sound blob over.
	shake := sha3.NewSHAKE256()
	shake.Write(packed)
	expected := make([]byte, mldsa87TrSize)
	shake.Read(expected)
	if !bytes.Equal(expected, privKeyBytes[mldsa87TrOffset:mldsa87TrOffset+mldsa87TrSize]) {
		return fmt.Errorf("mldsa87 private key does not carry its own public half")
	}

	// tr says nothing about t0, the tail of the blob, which Unpack also reads
	// verbatim and which signing consumes to build the hint. Nothing in the
	// packed public key can say what t0 had to be, so the only way to tell a
	// sound tail from a corrupt one is to use it: a blob whose t0 is wrong
	// loads clean, publishes the right public key, and then fails every
	// signature it produces against its own public half. Refusing here keeps
	// such a blob from occupying the key, which the guard above would then
	// refuse to load a sound one over. The probe is signed deterministically
	// so a load never depends on an entropy source and a given blob always
	// decides the same way.
	probe := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(privateKey, mldsa87LoadProbe, nil, false, probe); err != nil {
		return fmt.Errorf("unable to sign the load probe, %w", err)
	}
	if !mldsa87.Verify(publicKey, mldsa87LoadProbe, nil, probe) {
		return fmt.Errorf("mldsa87 private key cannot sign for its own public half")
	}

	key.privateKey = privateKey
	key.publicKey = publicKey
	return nil
}

func (key *MLDSA87Key) RegenerateKeyFromSeed(seed []byte, salt []byte) error {
	reader := NewDeterministicReader(seed, salt)
	publicKey, privateKey, err := mldsa87.GenerateKey(reader)
	if err != nil {
		return fmt.Errorf("unable to generate private key, %w", err)
	}
	key.publicKey = publicKey
	key.privateKey = privateKey
	return nil
}
