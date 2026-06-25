package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// pkce holds a PKCE code_verifier and its derived S256 code_challenge
// (RFC 7636).
type pkce struct {
	verifier  string
	challenge string
	method    string
}

// newPKCE generates a fresh high-entropy code_verifier and the matching
// S256 code_challenge.
func newPKCE() (pkce, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return pkce{}, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return pkce{
		verifier:  verifier,
		challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
		method:    "S256",
	}, nil
}
