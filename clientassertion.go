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
	"math/big"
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

// signRequestObject builds a JWT-Secured Authorization Request (JAR, RFC 9101):
// a JWT that carries the authorization request parameters as claims, signed with
// the client's key. iss is the client_id, aud is the authorization server's
// issuer identifier, and params are merged in alongside the standard time claims.
func signRequestObject(clientID, audience string, key crypto.Signer, alg, kid string, params map[string]string) (string, error) {
	now := time.Now()
	jti, err := randomToken(16)
	if err != nil {
		return "", err
	}

	header := map[string]string{"alg": alg, "typ": "oauth-authz-req+jwt"}
	if kid != "" {
		header["kid"] = kid
	}
	claims := map[string]any{
		"iss": clientID,
		"aud": audience,
		"jti": jti,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	for k, v := range params {
		claims[k] = v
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

// encodeJWT builds a compact JWS from the given header and claims, signed with key.
func encodeJWT(key crypto.Signer, alg string, header, claims map[string]any) (string, error) {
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

// publicJWK renders a signer's public key as a JWK (RFC 7517), for the DPoP
// proof header.
func publicJWK(key crypto.Signer) (map[string]any, error) {
	switch pub := key.Public().(type) {
	case *rsa.PublicKey:
		eb := big.NewInt(int64(pub.E)).Bytes()
		return map[string]any{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(eb),
		}, nil
	case *ecdsa.PublicKey:
		size := (pub.Params().BitSize + 7) / 8
		x := make([]byte, size)
		y := make([]byte, size)
		pub.X.FillBytes(x)
		pub.Y.FillBytes(y)
		return map[string]any{
			"kty": "EC",
			"crv": pub.Params().Name,
			"x":   base64.RawURLEncoding.EncodeToString(x),
			"y":   base64.RawURLEncoding.EncodeToString(y),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported public key type %T", pub)
	}
}

// signDPoPProof builds a DPoP proof JWT (RFC 9449): typ "dpop+jwt", the public
// key in the header jwk, and htm/htu/jti/iat claims binding it to this request.
// nonce is included when the AS has issued a DPoP-Nonce; ath binds it to an
// access token (for resource requests) and may be empty.
func signDPoPProof(key crypto.Signer, alg, htm, htu, nonce, ath string) (string, error) {
	jwk, err := publicJWK(key)
	if err != nil {
		return "", err
	}
	jti, err := randomToken(16)
	if err != nil {
		return "", err
	}
	header := map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": jwk}
	claims := map[string]any{
		"jti": jti,
		"htm": htm,
		"htu": htu,
		"iat": time.Now().Unix(),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if ath != "" {
		claims["ath"] = ath
	}
	return encodeJWT(key, alg, header, claims)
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
