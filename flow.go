package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// stepStatus marks how a flow step ended.
type stepStatus string

const (
	stepOK    stepStatus = "ok"
	stepError stepStatus = "error"
)

// Field is one labelled value displayed under a step.
type Field struct {
	Key   string
	Value string
}

// Step is a single stage of the authorization flow, with its inputs/outputs.
type Step struct {
	Title  string
	Status stepStatus
	Fields []Field
	Error  string
}

// FlowResult is the full record of an authorization-request build, including
// every step (for display) and the artefacts needed for the token exchange.
type FlowResult struct {
	Steps        []Step
	ClientID     string
	AuthURL      string
	RequestURI   string
	ExpiresIn    int
	CodeVerifier string
	State        string
	Nonce        string
	Exchanges    []HTTPExchange
}

func (r *FlowResult) ok(title string, fields ...Field) {
	r.Steps = append(r.Steps, Step{Title: title, Status: stepOK, Fields: fields})
}

func (r *FlowResult) fail(title string, err error) error {
	r.Steps = append(r.Steps, Step{Title: title, Status: stepError, Error: err.Error()})
	return err
}

// buildAuthorization runs the OpenID4VCI authorization request up to (and
// including) PAR, recording each step. It always returns a non-nil
// *FlowResult so partial progress can be displayed even on failure.
//
// chosenAS selects which of the issuer's authorization_servers to use; an empty
// value falls back to the first one advertised.
func buildAuthorization(ctx context.Context, cfg config, chosenAS string) (*FlowResult, error) {
	res := &FlowResult{}
	lg := newHTTPLog()
	defer func() { res.Exchanges = lg.snapshot() }()
	metaClient := newLoggingClient(nil, lg)

	// 1. Discover the credential issuer and its authorization server.
	var issuer IssuerMetadata
	if err := fetchJSON(ctx, metaClient, cfg.issuerMetadataURL, &issuer); err != nil {
		return res, res.fail("Discover credential issuer", err)
	}
	if len(issuer.AuthorizationServers) == 0 {
		return res, res.fail("Discover credential issuer", fmt.Errorf("metadata lists no authorization_servers"))
	}
	asIssuer := chosenAS
	if asIssuer == "" {
		asIssuer = issuer.AuthorizationServers[0]
	} else if !contains(issuer.AuthorizationServers, asIssuer) {
		return res, res.fail("Discover credential issuer",
			fmt.Errorf("chosen authorization server %q is not listed in the issuer metadata", asIssuer))
	}
	if _, ok := issuer.CredentialConfigurationsSupported[cfg.credConfigID]; !ok {
		return res, res.fail("Discover credential issuer",
			fmt.Errorf("credential %q is not in credential_configurations_supported", cfg.credConfigID))
	}
	res.ok("Discover credential issuer",
		Field{"metadata URL", cfg.issuerMetadataURL},
		Field{"credential_issuer", issuer.CredentialIssuer},
		Field{"credential_endpoint", issuer.CredentialEndpoint},
		Field{"authorization server", asIssuer},
		Field{"credential", cfg.credConfigID},
	)

	// 2. Discover the authorization server's endpoints.
	asMeta, err := fetchASMetadata(ctx, metaClient, asIssuer)
	if err != nil {
		return res, res.fail("Discover authorization server", err)
	}
	if !contains(asMeta.CodeChallengeMethodsSupported, "S256") {
		return res, res.fail("Discover authorization server",
			fmt.Errorf("S256 PKCE not supported: %v", asMeta.CodeChallengeMethodsSupported))
	}
	parEndpoint := asMeta.PushedAuthorizationRequestEndpoint
	if alias := asMeta.MTLSEndpointAliases.PushedAuthorizationRequestEndpoint; alias != "" {
		parEndpoint = alias
	}
	res.ok("Discover authorization server",
		Field{"issuer", asMeta.Issuer},
		Field{"authorization_endpoint", asMeta.AuthorizationEndpoint},
		Field{"PAR endpoint (mTLS)", parEndpoint},
		Field{"token_endpoint (mTLS)", asMeta.MTLSEndpointAliases.TokenEndpoint},
		Field{"cert-bound access tokens", fmt.Sprintf("%t", asMeta.TLSClientCertificateBoundAccessTokens)},
		Field{"code_challenge_methods", strings.Join(asMeta.CodeChallengeMethodsSupported, ", ")},
	)

	// 3. mTLS transport (transport cert) + client identity (signing cert).
	mtlsTransport, err := loadTLSTransport(cfg.transportCertPath, cfg.transportKeyPath)
	if err != nil {
		return res, res.fail("Load client certificates", err)
	}
	mtlsClient := newLoggingClient(mtlsTransport, lg)
	if cfg.clientID == "" {
		if cfg.clientID, err = clientIDFromCert(cfg.signingCertPath); err != nil {
			return res, res.fail("Load client certificates", err)
		}
	}
	res.ClientID = cfg.clientID
	res.ok("Load client certificates",
		Field{"transport cert (mTLS)", cfg.transportCertPath},
		Field{"transport key", cfg.transportKeyPath},
		Field{"signing cert", cfg.signingCertPath},
		Field{"signing key", cfg.signingKeyPath},
		Field{"client_id (signing cert CN)", cfg.clientID},
	)

	// 4. PKCE.
	p, err := newPKCE()
	if err != nil {
		return res, res.fail("Generate PKCE", err)
	}
	res.CodeVerifier = p.verifier
	res.ok("Generate PKCE",
		Field{"code_verifier", p.verifier},
		Field{"code_challenge", p.challenge},
		Field{"code_challenge_method", p.method},
	)

	// 5. private_key_jwt client assertion (signed with the signing key).
	key, err := loadPrivateKey(cfg.signingKeyPath)
	if err != nil {
		return res, res.fail("Sign private_key_jwt client assertion", err)
	}
	alg := cfg.alg
	if alg == "" {
		if alg, err = defaultAlg(key); err != nil {
			return res, res.fail("Sign private_key_jwt client assertion", err)
		}
	}
	audience := cfg.audience
	if audience == "" {
		audience = asMeta.Issuer
	}
	assertion, err := signClientAssertion(cfg.clientID, audience, key, alg, cfg.kid)
	if err != nil {
		return res, res.fail("Sign private_key_jwt client assertion", err)
	}
	res.ok("Sign private_key_jwt client assertion",
		Field{"alg", alg},
		Field{"aud", audience},
		Field{"client_assertion", assertion},
	)

	// 6. Name the wanted credential via authorization_details and push the request.
	details := []authorizationDetail{{
		Type:                      "openid_credential",
		CredentialConfigurationID: cfg.credConfigID,
		Locations:                 []string{issuer.CredentialIssuer},
	}}
	detailsJSON, err := json.Marshal(details)
	if err != nil {
		return res, res.fail("Pushed Authorization Request (PAR)", err)
	}
	if res.State, err = randomToken(16); err != nil {
		return res, res.fail("Pushed Authorization Request (PAR)", err)
	}
	if res.Nonce, err = randomToken(16); err != nil {
		return res, res.fail("Pushed Authorization Request (PAR)", err)
	}

	form := url.Values{}
	form.Set("client_id", cfg.clientID)
	form.Set("response_type", "code")
	form.Set("redirect_uri", cfg.redirectURI)
	if cfg.scope != "" {
		form.Set("scope", cfg.scope)
	}
	form.Set("authorization_details", string(detailsJSON))
	form.Set("code_challenge", p.challenge)
	form.Set("code_challenge_method", p.method)
	form.Set("state", res.State)
	form.Set("nonce", res.Nonce)
	form.Set("client_assertion_type", clientAssertionType)
	form.Set("client_assertion", assertion)

	par, err := pushAuthorizationRequest(ctx, mtlsClient, parEndpoint, form)
	if err != nil {
		return res, res.fail("Pushed Authorization Request (PAR)", err)
	}
	res.RequestURI = par.RequestURI
	res.ExpiresIn = par.ExpiresIn
	res.ok("Pushed Authorization Request (PAR)",
		Field{"endpoint", parEndpoint},
		Field{"authorization_details", string(detailsJSON)},
		Field{"scope", cfg.scope},
		Field{"redirect_uri", cfg.redirectURI},
		Field{"state", res.State},
		Field{"nonce", res.Nonce},
		Field{"request_uri", par.RequestURI},
		Field{"expires_in", fmt.Sprintf("%d seconds", par.ExpiresIn)},
	)

	// 7. Front-channel authorization URL.
	res.AuthURL = asMeta.AuthorizationEndpoint + "?" + url.Values{
		"client_id":   {cfg.clientID},
		"request_uri": {par.RequestURI},
	}.Encode()
	res.ok("Authorization request ready",
		Field{"authorization_endpoint", asMeta.AuthorizationEndpoint},
		Field{"authorize URL", res.AuthURL},
	)

	return res, nil
}

// printSteps renders the flow result as plain text for the CLI.
func printSteps(w io.Writer, res *FlowResult) {
	for i, s := range res.Steps {
		marker := "OK"
		if s.Status == stepError {
			marker = "FAILED"
		}
		fmt.Fprintf(w, "[%d] %s — %s\n", i+1, s.Title, marker)
		if s.Error != "" {
			fmt.Fprintf(w, "      error: %s\n", s.Error)
		}
		for _, f := range s.Fields {
			fmt.Fprintf(w, "      %s: %s\n", f.Key, f.Value)
		}
		fmt.Fprintln(w)
	}
	if res.AuthURL != "" {
		fmt.Fprintln(w, "Open this URL in the browser to authenticate:")
		fmt.Fprintln(w, " ", res.AuthURL)
	}
}
