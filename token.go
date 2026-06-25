package main

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// decodeJWTClaims parses (without verifying) the payload of a compact JWS/JWT and
// returns its claims. Used to read JARM authorization responses for display.
func decodeJWTClaims(jwt string) (map[string]any, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not a JWT (%d segments)", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("parse claims: %w", err)
	}
	return claims, nil
}

// tokenResponse is the OAuth token endpoint response. Per OID4VCI §6 it may also
// carry authorization_details whose entries include credential_identifiers.
type tokenResponse struct {
	AccessToken          string             `json:"access_token"`
	TokenType            string             `json:"token_type"`
	ExpiresIn            int                `json:"expires_in"`
	Scope                string             `json:"scope"`
	RefreshToken         string             `json:"refresh_token,omitempty"`
	CNonce               string             `json:"c_nonce,omitempty"`
	CNonceExpiresIn      int                `json:"c_nonce_expires_in,omitempty"`
	AuthorizationDetails []tokenAuthzDetail `json:"authorization_details,omitempty"`
}

// tokenAuthzDetail is one authorization_details entry in the token response,
// binding a requested credential to the identifiers usable at the credential
// endpoint.
type tokenAuthzDetail struct {
	Type                      string   `json:"type"`
	CredentialConfigurationID string   `json:"credential_configuration_id,omitempty"`
	CredentialIdentifiers     []string `json:"credential_identifiers,omitempty"`
}

// credentialIdentifiers flattens every credential_identifier carried in the
// token response's authorization_details.
func (t *tokenResponse) credentialIdentifiers() []string {
	var ids []string
	for _, d := range t.AuthorizationDetails {
		ids = append(ids, d.CredentialIdentifiers...)
	}
	return ids
}

// postToken POSTs a form-encoded grant to the (mTLS) token endpoint with a DPoP
// proof (RFC 9449) and decodes the token response. If the AS answers with a
// use_dpop_nonce challenge it re-signs the proof with the supplied DPoP-Nonce and
// retries once.
func postToken(ctx context.Context, client *http.Client, endpoint string, form url.Values, dpopKey crypto.Signer, dpopAlg string) (*tokenResponse, error) {
	nonce := ""
	for attempt := 0; attempt < 2; attempt++ {
		proof, err := signDPoPProof(dpopKey, dpopAlg, http.MethodPost, endpoint, nonce, "")
		if err != nil {
			return nil, fmt.Errorf("build DPoP proof: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, fmt.Errorf("build token request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("DPoP", proof)

		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("post token: %w", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			var tr tokenResponse
			if err := json.Unmarshal(body, &tr); err != nil {
				return nil, fmt.Errorf("decode token response: %w (body: %s)", err, strings.TrimSpace(string(body)))
			}
			if tr.AccessToken == "" {
				return nil, fmt.Errorf("token response missing access_token (body: %s)", strings.TrimSpace(string(body)))
			}
			return &tr, nil
		}

		// RFC 9449 §8: the AS may demand a server-chosen nonce. Retry once with it.
		if attempt == 0 && usesDPoPNonce(body) {
			if n := resp.Header.Get("DPoP-Nonce"); n != "" {
				nonce = n
				continue
			}
		}
		return nil, fmt.Errorf("token endpoint returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	return nil, fmt.Errorf("token endpoint kept demanding a DPoP nonce")
}

// usesDPoPNonce reports whether an error body carries error=use_dpop_nonce.
func usesDPoPNonce(body []byte) bool {
	var e struct {
		Error string `json:"error"`
	}
	return json.Unmarshal(body, &e) == nil && e.Error == "use_dpop_nonce"
}
