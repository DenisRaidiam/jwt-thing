package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// nonceResponse is the OID4VCI Nonce Endpoint response (§7).
type nonceResponse struct {
	CNonce string `json:"c_nonce"`
}

// credentialResponse is the Credential Endpoint response (§8.3). In 1.0 the
// issued credential(s) arrive under "credentials"; older drafts used a single
// "credential". A transaction_id signals deferred issuance.
type credentialResponse struct {
	Credential    json.RawMessage      `json:"credential,omitempty"`
	Credentials   []credentialEnvelope `json:"credentials,omitempty"`
	TransactionID string               `json:"transaction_id,omitempty"`
	Notification  string               `json:"notification_id,omitempty"`
}

type credentialEnvelope struct {
	Credential json.RawMessage `json:"credential"`
}

// issued flattens the returned credential(s) into display strings.
func (c *credentialResponse) issued() []string {
	var out []string
	add := func(raw json.RawMessage) {
		s := strings.TrimSpace(string(raw))
		if s == "" {
			return
		}
		// A credential is usually a JSON string (compact SD-JWT); unquote it.
		var str string
		if json.Unmarshal(raw, &str) == nil {
			out = append(out, str)
			return
		}
		out = append(out, s)
	}
	add(c.Credential)
	for _, e := range c.Credentials {
		add(e.Credential)
	}
	return out
}

// authorizedPOST performs a POST carrying the (DPoP-bound or Bearer) access token
// and, for DPoP, a proof with the access-token hash (ath). It retries once on a
// DPoP-Nonce challenge and returns the response status and body.
func authorizedPOST(ctx context.Context, client *http.Client, endpoint, contentType string, body []byte, accessToken, tokenType string, dpopKey crypto.Signer, dpopAlg string) (int, []byte, error) {
	useDPoP := strings.EqualFold(tokenType, "DPoP")
	sum := sha256.Sum256([]byte(accessToken))
	ath := base64.RawURLEncoding.EncodeToString(sum[:])

	nonce := ""
	for attempt := 0; attempt < 2; attempt++ {
		var rdr io.Reader
		if body != nil {
			rdr = strings.NewReader(string(body))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, rdr)
		if err != nil {
			return 0, nil, err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("Accept", "application/json")
		if accessToken != "" {
			if useDPoP {
				proof, err := signDPoPProof(dpopKey, dpopAlg, http.MethodPost, endpoint, nonce, ath)
				if err != nil {
					return 0, nil, fmt.Errorf("build DPoP proof: %w", err)
				}
				req.Header.Set("DPoP", proof)
				req.Header.Set("Authorization", "DPoP "+accessToken)
			} else {
				req.Header.Set("Authorization", "Bearer "+accessToken)
			}
		}

		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if attempt == 0 && useDPoP && resp.Header.Get("DPoP-Nonce") != "" &&
			(resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized) {
			nonce = resp.Header.Get("DPoP-Nonce")
			continue
		}
		return resp.StatusCode, respBody, nil
	}
	return 0, nil, fmt.Errorf("kept demanding a DPoP nonce")
}

// getNonce fetches a fresh c_nonce from the Nonce Endpoint (§7). OID4VCI says it
// is unauthenticated, but this deployment requires the access token, so we send
// it (DPoP-bound) like any other resource request.
func getNonce(ctx context.Context, client *http.Client, endpoint, accessToken, tokenType string, dpopKey crypto.Signer, dpopAlg string) (string, error) {
	status, body, err := authorizedPOST(ctx, client, endpoint, "", nil, accessToken, tokenType, dpopKey, dpopAlg)
	if err != nil {
		return "", fmt.Errorf("post nonce: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("nonce endpoint returned %d: %s", status, strings.TrimSpace(string(body)))
	}
	var nr nonceResponse
	if err := json.Unmarshal(body, &nr); err != nil {
		return "", fmt.Errorf("decode nonce response: %w (body: %s)", err, strings.TrimSpace(string(body)))
	}
	if nr.CNonce == "" {
		return "", fmt.Errorf("nonce response missing c_nonce (body: %s)", strings.TrimSpace(string(body)))
	}
	return nr.CNonce, nil
}

// signCredentialProof builds the holder's JWT proof of possession (Appendix F.1):
// header typ "openid4vci-proof+jwt" carrying the holder public key (jwk), payload
// binding aud=credential_issuer, iat, and the c_nonce. The issued credential is
// bound to this key.
func signCredentialProof(holderKey crypto.Signer, alg, clientID, credentialIssuer, nonce string) (string, error) {
	jwk, err := publicJWK(holderKey)
	if err != nil {
		return "", err
	}
	header := map[string]any{"typ": "openid4vci-proof+jwt", "alg": alg, "jwk": jwk}
	claims := map[string]any{
		"aud":   credentialIssuer,
		"iat":   time.Now().Unix(),
		"nonce": nonce,
	}
	if clientID != "" {
		claims["iss"] = clientID
	}
	return encodeJWT(holderKey, alg, header, claims)
}

// postCredential POSTs the credential request with the (DPoP-bound) access token
// and a DPoP proof carrying the access-token hash (ath). It retries once on a
// DPoP-Nonce challenge from the resource server.
func postCredential(ctx context.Context, client *http.Client, endpoint, accessToken, tokenType string, body []byte, dpopKey crypto.Signer, dpopAlg string) (*credentialResponse, error) {
	status, respBody, err := authorizedPOST(ctx, client, endpoint, "application/json", body, accessToken, tokenType, dpopKey, dpopAlg)
	if err != nil {
		return nil, fmt.Errorf("post credential: %w", err)
	}
	if status != http.StatusOK && status != http.StatusCreated && status != http.StatusAccepted {
		return nil, fmt.Errorf("credential endpoint returned %d: %s", status, strings.TrimSpace(string(respBody)))
	}
	var cr credentialResponse
	if err := json.Unmarshal(respBody, &cr); err != nil {
		return nil, fmt.Errorf("decode credential response: %w (body: %s)", err, strings.TrimSpace(string(respBody)))
	}
	return &cr, nil
}

// newHolderKey generates a fresh EC P-256 key for ES256 holder binding.
func newHolderKey() (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// credentialCheck is one validation result shown on the verdict page. Detail is
// what was found in the credential; Expected describes what a valid credential
// has for this check.
type credentialCheck struct {
	Name     string
	OK       bool
	Detail   string
	Expected string
}

// credentialValidation is the overall verdict for an issued credential.
type credentialValidation struct {
	Valid  bool
	Checks []credentialCheck
}

// validateCredential checks a returned SD-JWT VC: that it parses, carries the
// expected claims, is unexpired, and — the key point of OID4VCI — is bound to the
// holder's proof key via cnf.jwk. Issuer signature is not cryptographically
// verified here.
func validateCredential(raw string, holderKey crypto.Signer) credentialValidation {
	var checks []credentialCheck
	add := func(name string, ok bool, found, expected string) {
		if found == "" {
			found = "(none)"
		}
		checks = append(checks, credentialCheck{Name: name, OK: ok, Detail: found, Expected: expected})
	}

	gotCred := strings.TrimSpace(raw) != ""
	add("Credential returned", gotCred, presentMissing(gotCred, "received", "empty"),
		"A credential string returned by the credential endpoint")

	// Decode the issuer-signed JWT payload directly from the raw credential.
	var payload map[string]any
	parts := strings.Split(strings.TrimSpace(raw), "~")
	seg := strings.Split(parts[0], ".")
	parsed := false
	if len(seg) >= 2 {
		if b, err := base64.RawURLEncoding.DecodeString(seg[1]); err == nil {
			parsed = json.Unmarshal(b, &payload) == nil
		}
	}
	add("Parses as SD-JWT VC", parsed, presentMissing(parsed, "valid", "unparseable"),
		"Compact form <header>.<payload>.<sig>~<disclosure>~… ")

	vct, _ := payload["vct"].(string)
	add("Has credential type (vct)", vct != "", presentMissing(vct != "", "present", "missing"),
		"A vct claim naming the credential type (the configuration's vct URL)")

	iss, _ := payload["iss"].(string)
	add("Has issuer (iss)", iss != "", presentMissing(iss != "", "present", "missing"),
		"An iss claim with the credential issuer URL")

	expOK, expFound := true, "none"
	if v, ok := payload["exp"].(float64); ok {
		exp := time.Unix(int64(v), 0).UTC()
		expOK = time.Now().Before(exp)
		expFound = presentMissing(expOK, "valid", "expired")
	}
	add("Not expired", expOK, expFound, "exp in the future, or no exp claim")

	bindingOK, bindingFound := false, "missing"
	if cnf, ok := payload["cnf"].(map[string]any); ok {
		if jwk, ok := cnf["jwk"].(map[string]any); ok {
			if holderJWK, err := publicJWK(holderKey); err == nil && jwkEqual(jwk, holderJWK) {
				bindingOK, bindingFound = true, "match"
			} else {
				bindingFound = "mismatch"
			}
		}
	}
	add("Bound to proof key (cnf)", bindingOK, bindingFound,
		"cnf.jwk equal to the holder public key from your JWT proof")

	valid := true
	for _, c := range checks {
		if !c.OK {
			valid = false
		}
	}
	return credentialValidation{Valid: valid, Checks: checks}
}

// parseEndpointError pulls a concise error code and description out of a verbose
// endpoint error string that embeds an OAuth JSON error body, e.g.
// `credential endpoint returned 400: {"error":"invalid_proof","error_description":"…"}`.
func parseEndpointError(msg string) (code, desc string) {
	i := strings.IndexByte(msg, '{')
	if i < 0 {
		return "", ""
	}
	var e struct {
		Error string `json:"error"`
		Desc  string `json:"error_description"`
	}
	if json.Unmarshal([]byte(msg[i:]), &e) != nil {
		return "", ""
	}
	desc = strings.TrimSpace(strings.TrimPrefix(e.Desc, e.Error+":"))
	return e.Error, desc
}

// presentMissing returns yes when ok, otherwise no — for terse "found" values.
func presentMissing(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

// jwkEqual compares the identifying members of two JWKs (RSA or EC).
func jwkEqual(a, b map[string]any) bool {
	for _, k := range []string{"kty", "crv", "x", "y", "n", "e"} {
		av, aok := a[k]
		bv, bok := b[k]
		if aok != bok {
			return false
		}
		if aok && fmt.Sprint(av) != fmt.Sprint(bv) {
			return false
		}
	}
	return true
}

// sdJWT is a decoded SD-JWT VC, split for display: the issuer-signed JWT's
// header and payload, the selective-disclosure entries, and any key-binding JWT.
type sdJWT struct {
	Header      string
	Payload     string
	Disclosures []string
	KeyBinding  string
}

// decodeSDJWT splits and base64url-decodes an SD-JWT VC for display
// (issuer-jwt~disclosure~...~[kb-jwt]). It does not verify signatures.
func decodeSDJWT(raw string) sdJWT {
	var out sdJWT
	parts := strings.Split(strings.TrimSpace(raw), "~")
	if len(parts) == 0 {
		return out
	}
	if seg := strings.Split(parts[0], "."); len(seg) >= 2 {
		if h, err := base64.RawURLEncoding.DecodeString(seg[0]); err == nil {
			out.Header = prettyBody(string(h))
		}
		if p, err := base64.RawURLEncoding.DecodeString(seg[1]); err == nil {
			out.Payload = prettyBody(string(p))
		}
	}
	for _, d := range parts[1:] {
		if d == "" {
			continue
		}
		// A segment with dots is the key-binding JWT, not a disclosure.
		if strings.Contains(d, ".") {
			out.KeyBinding = d
			continue
		}
		if b, err := base64.RawURLEncoding.DecodeString(d); err == nil {
			out.Disclosures = append(out.Disclosures, prettyBody(string(b)))
		} else {
			out.Disclosures = append(out.Disclosures, d)
		}
	}
	return out
}
