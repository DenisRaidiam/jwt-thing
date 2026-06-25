package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"time"
)

// loadPrivateKey reads a PEM-encoded private key (PKCS#8, PKCS#1 RSA, or SEC1 EC).
func loadPrivateKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported PKCS#8 key type %T", k)
		}
		return signer, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("could not parse private key in %s (tried PKCS#8, PKCS#1, SEC1)", path)
}

// defaultAlg picks a JWS signing alg appropriate for the key type.
func defaultAlg(key crypto.Signer) (string, error) {
	switch key.(type) {
	case *rsa.PrivateKey:
		return "PS256", nil
	case *ecdsa.PrivateKey:
		return "ES256", nil
	default:
		return "", fmt.Errorf("cannot pick a default alg for key type %T", key)
	}
}

// signClientAssertion builds a private_key_jwt client assertion (RFC 7523):
// a short-lived JWT with iss=sub=client_id, aud=audience, signed with the
// client's private key.
func signClientAssertion(clientID, audience string, key crypto.Signer, alg, kid string) (string, error) {
	now := time.Now()
	jti, err := randomToken(16)
	if err != nil {
		return "", err
	}

	header := map[string]string{"alg": alg, "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	claims := map[string]any{
		"iss": clientID,
		"sub": clientID,
		"aud": audience,
		"jti": jti,
		"iat": now.Unix(),
		"exp": now.Add(60 * time.Second).Unix(),
	}

	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)

	sig, err := signJWS(key, alg, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// signJWS produces a JWS signature over data for the given alg.
func signJWS(key crypto.Signer, alg string, data []byte) ([]byte, error) {
	sum := sha256.Sum256(data)
	switch alg {
	case "PS256":
		rk, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PS256 requires an RSA key, got %T", key)
		}
		return rsa.SignPSS(rand.Reader, rk, crypto.SHA256, sum[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA256,
		})
	case "RS256":
		rk, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("RS256 requires an RSA key, got %T", key)
		}
		return rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, sum[:])
	case "ES256":
		ek, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("ES256 requires an EC key, got %T", key)
		}
		r, s, err := ecdsa.Sign(rand.Reader, ek, sum[:])
		if err != nil {
			return nil, err
		}
		// JWS encodes the ECDSA signature as fixed-length R || S.
		size := (ek.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported signing alg %q", alg)
	}
}
