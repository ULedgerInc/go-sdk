package credential

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// joseMembers are the header names this package reads, and akpMembers the ones
// it reads inside a jwk.
var (
	joseMembers = []string{"alg", "typ", "kid", "jwk", "crit"}
	akpMembers  = []string{"kty", "alg", "pub"}
)

// screenJOSEHeader refuses a protected header that encoding/json would read
// differently from a stock JOSE library. encoding/json takes the last of two
// members with one name and matches names whatever their case, so a header
// naming two algorithms reads as one here and is refused elsewhere.
func screenJOSEHeader(headerJSON []byte) error {
	if err := refuseDuplicateMembers(headerJSON); err != nil {
		return err
	}

	members, err := screenMemberNames(headerJSON, joseMembers)
	if err != nil {
		return err
	}
	// RFC 7515 has a verifier refuse a critical extension it does not
	// implement, and this one implements none.
	if _, held := members["crit"]; held {
		return fmt.Errorf("critical header extensions are unsupported")
	}
	return nil
}

// screenMemberNames returns the members of a JSON object. It refuses a name
// that differs from a known one in case alone: JOSE names are case sensitive,
// so "ALG" names no algorithm.
func screenMemberNames(object []byte, known []string) (map[string]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(object, &members); err != nil {
		return nil, err
	}
	for name := range members {
		isMiscased := func(k string) bool { return name != k && strings.EqualFold(name, k) }
		if slices.ContainsFunc(known, isMiscased) {
			return nil, fmt.Errorf("member %q is wrongly cased", name)
		}
	}
	return members, nil
}

// refuseDuplicateMembers refuses a JSON document in which any object, at any
// depth, holds two members with one name.
func refuseDuplicateMembers(document []byte) error {
	// The decoder below reads tokens one at a time, so malformed input is
	// turned away first, along with nesting deeper than encoding/json allows.
	var whole json.RawMessage
	if err := json.Unmarshal(document, &whole); err != nil {
		return err
	}
	return walkMembers(json.NewDecoder(bytes.NewReader(document)))
}

func walkMembers(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	opening, isContainer := token.(json.Delim)
	if !isContainer {
		return nil
	}

	seen := map[json.Token]bool{}
	for decoder.More() {
		if opening == '{' {
			name, err := decoder.Token()
			if err != nil {
				return err
			}
			if seen[name] {
				return fmt.Errorf("member %q appears twice", name)
			}
			seen[name] = true
		}
		if err := walkMembers(decoder); err != nil {
			return err
		}
	}

	// Consume the closing delimiter, so the caller resumes after this value.
	_, err = decoder.Token()
	return err
}
