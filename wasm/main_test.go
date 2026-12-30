//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"
	"testing"
	"time"

	"github.com/ULedgerInc/go-sdk/pkg/crypto"
	"github.com/ULedgerInc/go-sdk/pkg/transaction"
	"github.com/ULedgerInc/go-sdk/pkg/wallet"
)

func TestParseKeyType(t *testing.T) {
	for in, want := range map[string]crypto.KeyType{
		"mldsa87": crypto.KeyTypeMlDSA87,
		"MLDSA87": crypto.KeyTypeMlDSA87,
		"MlDsa87": crypto.KeyTypeMlDSA87,
	} {
		got, err := parseKeyType(in)
		if err != nil || got != want {
			t.Errorf("parseKeyType(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	// The retired names sit here: a build that still took them would mint a
	// wallet this SDK can no longer sign with.
	for _, in := range []string{"", "mldsa-87", "rsa", "secp256k1", "ed25519"} {
		if _, err := parseKeyType(in); err == nil {
			t.Errorf("parseKeyType(%q) accepted an unknown key type", in)
		}
	}
}

// An unknown key type must reach JavaScript as a failure, never as a wallet
// minted under the default.
func TestGenerateWalletRejectsUnknownKeyType(t *testing.T) {
	res := generateWallet(js.Undefined(), []js.Value{js.ValueOf("mldsa-87")}).(js.Value)
	if res.Get("success").Bool() {
		t.Fatalf("generateWallet accepted an unknown key type: %v", res.Get("data"))
	}
}

// A key with no address must reach JavaScript as a failure, never as a success
// carrying an empty address.
func TestParseAddressRejectsAnUnusableKey(t *testing.T) {
	res := parseAddress(js.Undefined(), []js.Value{js.ValueOf("not hex")}).(js.Value)
	if res.Get("success").Bool() {
		t.Fatalf("parseAddress accepted a key that is not hex: %v", res.Get("data"))
	}

	res = parseAddress(js.Undefined(), []js.Value{js.ValueOf("0a1b2c3d")}).(js.Value)
	if !res.Get("success").Bool() {
		t.Fatalf("parseAddress refused a usable key: %s", res.Get("error").String())
	}
}

func TestCreateResultReportsMarshalFailure(t *testing.T) {
	res := createResult(make(chan int), nil)
	if res.Get("success").Bool() || res.Get("error").IsNull() {
		t.Fatalf("an unmarshalable result was reported as success")
	}
}

func TestSignTransactionInputSignsAsTheWallet(t *testing.T) {
	w, _, err := wallet.GenerateNewWallet("", crypto.KeyTypeMlDSA87, "", map[string]wallet.UL_AuthPermission{}, wallet.MakeEntropy(256))
	if err != nil {
		t.Fatal(err)
	}
	walletJson, _ := json.Marshal(wallet.WalletData{
		Address:       w.Address,
		KeyType:       w.GetKey().GetType(),
		PublicKeyHex:  w.GetKey().GetPublicKeyHex(false),
		PrivateKeyHex: w.GetKey().GetPrivateKeyHex(),
	})

	sign := func(payloadType, from string) js.Value {
		in, _ := json.Marshal(TransactionInputJS{BlockchainId: "chain", To: "to", From: from, Payload: "{}", PayloadType: payloadType})
		res := signTransactionInput(js.Undefined(), []js.Value{js.ValueOf(string(in)), js.ValueOf(string(walletJson))}).(js.Value)
		if !res.Get("success").Bool() {
			t.Fatalf("signTransactionInput failed: %s", res.Get("error").String())
		}
		return res.Get("data")
	}

	// A caller-supplied From that is not the signer would make the node reject the signature.
	data := sign("DATA", "someone-else")
	if got := data.Get("from").String(); got != w.Address {
		t.Fatalf("from = %q, want the signing wallet %q", got, w.Address)
	}
	ts, err := time.Parse(time.RFC3339, data.Get("senderTimestamp").String())
	if err != nil {
		t.Fatal(err)
	}
	signed := transaction.ULTransactionInput{
		BlockchainId: "chain", To: "to", From: w.Address, Payload: "{}", PayloadType: "DATA",
		SenderTimestamp: ts, KeyType: w.GetKey().GetType(),
	}
	sig, err := crypto.HexToBytes(data.Get("senderSignature").String())
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := w.GetKey().VerifyWithContext(crypto.DomainTransaction, signed.GetSignatureDigest(), sig); !ok || err != nil {
		t.Fatalf("signature does not verify over the digest with From set to the signer: %v", err)
	}

	// A delegated CREATE_WALLET names its parent, which is not the signing wallet's own address.
	if got := sign(transaction.TX_CREATE_WALLET.String(), "parent-addr").Get("from").String(); got != "parent-addr" {
		t.Fatalf("CREATE_WALLET from = %q, want the caller's parent", got)
	}
}
