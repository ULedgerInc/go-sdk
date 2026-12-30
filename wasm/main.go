//go:build js && wasm
// +build js,wasm

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"syscall/js"
	"time"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
	"github.com/ULedgerInc/go-sdk/pkg/wallet"
)

// WalletResult represents the JSON result for wallet operations
//
// PrivateKeyHex is returned because this module keeps no state: the JavaScript side holds the key and
// passes it back on every signing call. walletFromHex leaves it out because its caller supplied it.
type WalletResult struct {
	Address       string                              `json:"address"`
	Enabled       bool                                `json:"enabled"`
	Parent        string                              `json:"parent"`
	AuthGroups    map[string]wallet.UL_AuthPermission `json:"authGroups"`
	Mnemonic      string                              `json:"mnemonic,omitempty"`
	KeyType       string                              `json:"keyType"`
	PublicKeyHex  string                              `json:"publicKeyHex"`
	PrivateKeyHex string                              `json:"privateKeyHex,omitempty"`
}

// SignatureResult represents a signature response
type SignatureResult struct {
	SignatureHex string `json:"signatureHex"`
	MessageHash  string `json:"messageHash"`
}

// sdkVersion is stamped by wasm/build.sh with -ldflags "-X main.sdkVersion=...".
var sdkVersion = "dev"

// parseKeyType refuses an unrecognised key type instead of defaulting, so a caller asking for
// mldsa87 with a typo or different casing never ends up signing with secp256k1 unawares.
func parseKeyType(keyTypeStr string) (crypto.KeyType, error) {
	keyType := crypto.ParseCryptoKeyType(keyTypeStr)
	if !keyType.IsKnown() {
		return crypto.KeyTypeUnset, fmt.Errorf("unsupported key type %q, want one of %s", keyTypeStr, crypto.KnownKeyTypeNames())
	}

	return keyType, nil
}

// createResult wraps a response for JavaScript. The data makes a JSON round trip because js.ValueOf
// accepts only maps, slices and primitives; a failure there is reported, not returned as empty data.
func createResult(data interface{}, err error) js.Value {
	var jsonData interface{}
	if err == nil {
		var jsonBytes []byte
		if jsonBytes, err = json.Marshal(data); err == nil {
			err = json.Unmarshal(jsonBytes, &jsonData)
		}
	}
	if err != nil {
		return js.ValueOf(map[string]interface{}{"success": false, "error": err.Error(), "data": nil})
	}
	return js.ValueOf(map[string]interface{}{"success": true, "error": nil, "data": jsonData})
}

// ==================== Wallet Functions ====================

// generateWallet creates a new wallet with a random mnemonic
// Args: keyType (string), password (string), parent (string, optional), entropy (int, optional)
func generateWallet(this js.Value, args []js.Value) interface{} {
	// Parse arguments with defaults
	keyTypeStr := crypto.DEFAULT_KEY_TYPE.String()
	password := ""
	parent := ""
	entropyBits := 256

	if len(args) > 0 && !args[0].IsUndefined() && !args[0].IsNull() {
		keyTypeStr = args[0].String()
	}
	if len(args) > 1 && !args[1].IsUndefined() && !args[1].IsNull() {
		password = args[1].String()
	}
	if len(args) > 2 && !args[2].IsUndefined() && !args[2].IsNull() {
		parent = args[2].String()
	}
	if len(args) > 3 && !args[3].IsUndefined() && !args[3].IsNull() {
		entropyBits = args[3].Int()
	}

	keyType, err := parseKeyType(keyTypeStr)
	if err != nil {
		return createResult(nil, err)
	}

	entropy := wallet.MakeEntropy(entropyBits)
	authGroups := make(map[string]wallet.UL_AuthPermission)

	w, mnemonic, err := wallet.GenerateNewWallet(password, keyType, parent, authGroups, entropy)
	if err != nil {
		return createResult(nil, err)
	}

	result := WalletResult{
		Address:       w.Address,
		Enabled:       w.Enabled,
		Parent:        w.Parent,
		AuthGroups:    w.AuthGroups,
		Mnemonic:      mnemonic,
		KeyType:       keyType.String(),
		PublicKeyHex:  w.GetKey().GetPublicKeyHex(false),
		PrivateKeyHex: w.GetKey().GetPrivateKeyHex(),
	}

	return createResult(result, nil)
}

// walletFromMnemonic restores a wallet from a mnemonic phrase
// Args: mnemonic (string), password (string), keyType (string)
func walletFromMnemonic(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return createResult(nil, fmt.Errorf("mnemonic is required"))
	}

	mnemonic := args[0].String()
	password := ""
	keyTypeStr := crypto.DEFAULT_KEY_TYPE.String()

	if len(args) > 1 && !args[1].IsUndefined() && !args[1].IsNull() {
		password = args[1].String()
	}
	if len(args) > 2 && !args[2].IsUndefined() && !args[2].IsNull() {
		keyTypeStr = args[2].String()
	}

	keyType, err := parseKeyType(keyTypeStr)
	if err != nil {
		return createResult(nil, err)
	}

	w, err := wallet.GenerateFromMnemonic(mnemonic, password, keyType)
	if err != nil {
		return createResult(nil, err)
	}

	result := WalletResult{
		Address:       w.Address,
		Enabled:       w.Enabled,
		Parent:        w.Parent,
		AuthGroups:    w.AuthGroups,
		Mnemonic:      mnemonic,
		KeyType:       keyType.String(),
		PublicKeyHex:  w.GetKey().GetPublicKeyHex(false),
		PrivateKeyHex: w.GetKey().GetPrivateKeyHex(),
	}

	return createResult(result, nil)
}

// walletFromHex creates a wallet from hex-encoded keys
// Args: publicKeyHex (string), privateKeyHex (string), keyType (string)
func walletFromHex(this js.Value, args []js.Value) interface{} {
	if len(args) < 2 {
		return createResult(nil, fmt.Errorf("publicKeyHex and privateKeyHex are required"))
	}

	publicKeyHex := args[0].String()
	privateKeyHex := args[1].String()
	keyTypeStr := crypto.DEFAULT_KEY_TYPE.String()

	if len(args) > 2 && !args[2].IsUndefined() && !args[2].IsNull() {
		keyTypeStr = args[2].String()
	}

	keyType, err := parseKeyType(keyTypeStr)
	if err != nil {
		return createResult(nil, err)
	}

	w, err := wallet.GetWalletFromHex(publicKeyHex, privateKeyHex, keyType)
	if err != nil {
		return createResult(nil, err)
	}

	result := WalletResult{
		Address:      w.Address,
		Enabled:      w.Enabled,
		Parent:       w.Parent,
		AuthGroups:   w.AuthGroups,
		KeyType:      keyType.String(),
		PublicKeyHex: w.GetKey().GetPublicKeyHex(false),
	}

	return createResult(result, nil)
}

// walletFromJson parses a wallet from JSON string
// Args: jsonString (string), password (string)
func walletFromJson(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return createResult(nil, fmt.Errorf("JSON string is required"))
	}

	jsonStr := args[0].String()
	password := ""

	if len(args) > 1 && !args[1].IsUndefined() && !args[1].IsNull() {
		password = args[1].String()
	}

	w, err := wallet.FromJson(jsonStr, password)
	if err != nil {
		return createResult(nil, err)
	}

	result := WalletResult{
		Address:       w.Address,
		Enabled:       w.Enabled,
		Parent:        w.Parent,
		AuthGroups:    w.AuthGroups,
		KeyType:       w.GetKey().GetType().String(),
		PublicKeyHex:  w.GetKey().GetPublicKeyHex(false),
		PrivateKeyHex: w.GetKey().GetPrivateKeyHex(),
	}

	return createResult(result, nil)
}

// ==================== Crypto Functions ====================

// signMessage signs a message with a wallet's keys
// Args: publicKeyHex (string), privateKeyHex (string), message (string), keyType (string)
func signMessage(this js.Value, args []js.Value) interface{} {
	if len(args) < 3 {
		return createResult(nil, fmt.Errorf("publicKeyHex, privateKeyHex, and message are required"))
	}

	publicKeyHex := args[0].String()
	privateKeyHex := args[1].String()
	message := args[2].String()
	keyTypeStr := crypto.DEFAULT_KEY_TYPE.String()

	if len(args) > 3 && !args[3].IsUndefined() && !args[3].IsNull() {
		keyTypeStr = args[3].String()
	}

	keyType, err := parseKeyType(keyTypeStr)
	if err != nil {
		return createResult(nil, err)
	}

	// Use wallet.GetWalletFromHex which properly sets up both keys
	w, err := wallet.GetWalletFromHex(publicKeyHex, privateKeyHex, keyType)
	if err != nil {
		return createResult(nil, err)
	}

	// Sign the message
	messageBytes := []byte(message)
	signature, err := w.GetKey().SignData(messageBytes)
	if err != nil {
		return createResult(nil, err)
	}

	// Hash the message for reference
	hasher := crypto.GetHasherByType(keyType)
	hasher.Reset()
	hasher.Write(messageBytes)
	messageHash := hasher.Sum(nil)

	result := SignatureResult{
		SignatureHex: hex.EncodeToString(signature),
		MessageHash:  hex.EncodeToString(messageHash),
	}

	return createResult(result, nil)
}

// verifySignature verifies a signature against a message and public key
// Args: publicKeyHex (string), message (string), signatureHex (string), keyType (string)
func verifySignature(this js.Value, args []js.Value) interface{} {
	if len(args) < 3 {
		return createResult(nil, fmt.Errorf("publicKeyHex, message, and signatureHex are required"))
	}

	publicKeyHex := args[0].String()
	message := args[1].String()
	signatureHex := args[2].String()
	keyTypeStr := crypto.DEFAULT_KEY_TYPE.String()

	if len(args) > 3 && !args[3].IsUndefined() && !args[3].IsNull() {
		keyTypeStr = args[3].String()
	}

	keyType, err := parseKeyType(keyTypeStr)
	if err != nil {
		return createResult(nil, err)
	}

	hasher := crypto.GetHasherByType(keyType)
	key, err := crypto.GetKeyByType(keyType, hasher)
	if err != nil {
		return createResult(nil, err)
	}

	err = key.GeneratePublicKeyFromHex(false, publicKeyHex)
	if err != nil {
		return createResult(nil, err)
	}

	signature, err := hex.DecodeString(signatureHex)
	if err != nil {
		return createResult(nil, err)
	}

	messageBytes := []byte(message)
	valid, err := key.VerifySignature(messageBytes, signature)
	if err != nil {
		return createResult(nil, err)
	}

	// Hash the message for reference
	hasher.Reset()
	hasher.Write(messageBytes)
	messageHash := hasher.Sum(nil)

	return createResult(map[string]interface{}{
		"valid":       valid,
		"messageHash": hex.EncodeToString(messageHash),
	}, nil)
}

// hashMessage hashes a message using the specified key type's hasher
// Args: message (string), keyType (string)
func hashMessage(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return createResult(nil, fmt.Errorf("message is required"))
	}

	message := args[0].String()
	keyTypeStr := crypto.DEFAULT_KEY_TYPE.String()

	if len(args) > 1 && !args[1].IsUndefined() && !args[1].IsNull() {
		keyTypeStr = args[1].String()
	}

	keyType, err := parseKeyType(keyTypeStr)
	if err != nil {
		return createResult(nil, err)
	}

	hasher := crypto.GetHasherByType(keyType)
	hasher.Reset()
	hasher.Write([]byte(message))
	hash := hasher.Sum(nil)

	return createResult(map[string]interface{}{
		"hashHex": hex.EncodeToString(hash),
	}, nil)
}

// ==================== BIP39 Functions ====================

// generateMnemonic creates a new BIP39 mnemonic phrase
// Args: entropyBits (int) - 128, 160, 192, 224, or 256
func generateMnemonic(this js.Value, args []js.Value) interface{} {
	entropyBits := 256
	if len(args) > 0 && !args[0].IsUndefined() && !args[0].IsNull() {
		entropyBits = args[0].Int()
	}

	entropy := wallet.MakeEntropy(entropyBits)
	mnemonic, err := wallet.GenerateMnemonic(entropy)
	if err != nil {
		return createResult(nil, err)
	}

	return createResult(map[string]interface{}{
		"mnemonic":    mnemonic,
		"entropyBits": entropyBits,
	}, nil)
}

// validateMnemonic checks if a mnemonic phrase is valid
// Args: mnemonic (string)
func validateMnemonic(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return createResult(nil, fmt.Errorf("mnemonic is required"))
	}

	mnemonic := args[0].String()
	valid := wallet.ValidateMnemonic(mnemonic)

	return createResult(map[string]interface{}{
		"valid": valid,
	}, nil)
}

// mnemonicToSeed converts a mnemonic to a seed
// Args: mnemonic (string), passphrase (string)
func mnemonicToSeed(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return createResult(nil, fmt.Errorf("mnemonic is required"))
	}

	mnemonic := args[0].String()
	passphrase := ""
	if len(args) > 1 && !args[1].IsUndefined() && !args[1].IsNull() {
		passphrase = args[1].String()
	}

	seed, err := wallet.MnemonicToSeed(mnemonic, passphrase)
	if err != nil {
		return createResult(nil, err)
	}

	return createResult(map[string]interface{}{
		"seedHex": hex.EncodeToString(seed),
	}, nil)
}

// ==================== Utility Functions ====================

// parseAddress computes the address from a public key hex
// Args: publicKeyHex (string)
func parseAddress(this js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return createResult(nil, fmt.Errorf("publicKeyHex is required"))
	}

	publicKeyHex := args[0].String()
	address := wallet.ParseAddress(publicKeyHex)
	if address == "" {
		return createResult(nil, fmt.Errorf("publicKeyHex is empty or not hex"))
	}

	return createResult(map[string]interface{}{
		"address": address,
	}, nil)
}

// getSDKInfo returns information about the SDK
func getSDKInfo(this js.Value, args []js.Value) interface{} {
	return createResult(map[string]interface{}{
		"name":              "ULedger Go SDK",
		"version":           sdkVersion,
		"runtime":           "wasm",
		"supportedKeyTypes": strings.Split(crypto.KnownKeyTypeNames(), ", "),
	}, nil)
}

// ==================== Transaction Functions ====================

// TransactionInputJS represents the transaction input from JavaScript
type TransactionInputJS struct {
	BlockchainId string `json:"blockchainId"`
	To           string `json:"to"`
	From         string `json:"from"`
	Payload      string `json:"payload"`
	PayloadType  string `json:"payloadType"`
	Suggestor    string `json:"suggestor"`
}

// SignedTransactionResult represents the result of signing a transaction
type SignedTransactionResult struct {
	BlockchainId    string `json:"blockchainId"`
	To              string `json:"to"`
	From            string `json:"from"`
	Payload         string `json:"payload"`
	PayloadType     string `json:"payloadType"`
	Suggestor       string `json:"suggestor"`
	SenderSignature string `json:"senderSignature"`
	SenderTimestamp string `json:"senderTimestamp"`
	KeyType         string `json:"keyType"`
}

// signTransactionInput signs a transaction input with the proper commitment hashing
// Args: transactionInputJson (string), walletJson (string), password (string)
//
// The signed sender timestamp comes from this machine's clock, and the node rejects one more than
// 60 s old or 30 s ahead, so a badly skewed browser clock gets transactions rejected at submission.
func signTransactionInput(this js.Value, args []js.Value) interface{} {
	if len(args) < 2 {
		return createResult(nil, fmt.Errorf("transactionInputJson and walletJson are required"))
	}

	txInputJson := args[0].String()
	walletJson := args[1].String()
	password := ""

	if len(args) > 2 && !args[2].IsUndefined() && !args[2].IsNull() {
		password = args[2].String()
	}

	// Parse transaction input
	var txInput TransactionInputJS
	if err := json.Unmarshal([]byte(txInputJson), &txInput); err != nil {
		return createResult(nil, fmt.Errorf("failed to parse transaction input: %w", err))
	}

	// Parse wallet
	w, err := wallet.FromJson(walletJson, password)
	if err != nil {
		return createResult(nil, fmt.Errorf("failed to parse wallet: %w", err))
	}

	// From is in the signed digest and the node verifies against that wallet, so it must be the signer,
	// as in UL_TransactionSession.GenerateTransaction. A CREATE_WALLET names its parent, or none for a root.
	if txInput.PayloadType != transaction.TX_CREATE_WALLET.String() {
		txInput.From = w.Address
	}

	// Build the transaction input for signing
	curTime := time.Now().UTC()
	formattedTime, _ := time.Parse(time.RFC3339, curTime.Format(time.RFC3339))

	input := transaction.ULTransactionInput{
		BlockchainId:    txInput.BlockchainId,
		To:              txInput.To,
		From:            txInput.From,
		Payload:         txInput.Payload,
		PayloadType:     txInput.PayloadType,
		Suggestor:       txInput.Suggestor,
		SenderTimestamp: formattedTime,
		KeyType:         w.GetKey().GetType(),
	}

	// Same digest and domain as UL_TransactionSession.GenerateTransaction, or the node rejects the signature.
	signature, err := w.GetKey().SignWithContext(crypto.DomainTransaction, input.GetSignatureDigest())
	if err != nil {
		return createResult(nil, fmt.Errorf("failed to sign transaction: %w", err))
	}

	result := SignedTransactionResult{
		BlockchainId:    input.BlockchainId,
		To:              input.To,
		From:            input.From,
		Payload:         input.Payload,
		PayloadType:     input.PayloadType,
		Suggestor:       input.Suggestor,
		SenderSignature: crypto.BytesToHex(signature),
		SenderTimestamp: formattedTime.Format(time.RFC3339),
		KeyType:         w.GetKey().GetType().String(),
	}

	return createResult(result, nil)
}

// proveWalletPossession signs the proof a delegated CREATE_WALLET payload must carry
// Args: walletJson (string, the wallet being created), blockchainId (string), parent (string), password (string)
func proveWalletPossession(this js.Value, args []js.Value) interface{} {
	if len(args) < 3 {
		return createResult(nil, fmt.Errorf("walletJson, blockchainId, and parent are required"))
	}

	password := ""
	if len(args) > 3 && !args[3].IsUndefined() && !args[3].IsNull() {
		password = args[3].String()
	}

	w, err := wallet.FromJson(args[0].String(), password)
	if err != nil {
		return createResult(nil, fmt.Errorf("failed to parse wallet: %w", err))
	}

	proof, err := transaction.ProveWalletPossession(w, args[1].String(), args[2].String())
	if err != nil {
		return createResult(nil, err)
	}

	return createResult(map[string]string{"proofOfPossession": proof}, nil)
}

func main() {
	c := make(chan struct{}, 0)

	// Register all functions to the global 'uledger' object
	uledger := make(map[string]interface{})

	// Wallet functions
	uledger["generateWallet"] = js.FuncOf(generateWallet)
	uledger["walletFromMnemonic"] = js.FuncOf(walletFromMnemonic)
	uledger["walletFromHex"] = js.FuncOf(walletFromHex)
	uledger["walletFromJson"] = js.FuncOf(walletFromJson)

	// Crypto functions
	uledger["signMessage"] = js.FuncOf(signMessage)
	uledger["verifySignature"] = js.FuncOf(verifySignature)
	uledger["hashMessage"] = js.FuncOf(hashMessage)

	// BIP39 functions
	uledger["generateMnemonic"] = js.FuncOf(generateMnemonic)
	uledger["validateMnemonic"] = js.FuncOf(validateMnemonic)
	uledger["mnemonicToSeed"] = js.FuncOf(mnemonicToSeed)

	// Utility functions
	uledger["parseAddress"] = js.FuncOf(parseAddress)
	uledger["getSDKInfo"] = js.FuncOf(getSDKInfo)

	// Transaction functions
	uledger["signTransactionInput"] = js.FuncOf(signTransactionInput)
	uledger["proveWalletPossession"] = js.FuncOf(proveWalletPossession)

	js.Global().Set("uledger", js.ValueOf(uledger))

	fmt.Println("ULedger WASM SDK initialized")

	// Keep the Go runtime alive
	<-c
}
