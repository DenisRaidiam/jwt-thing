package main

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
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
	Steps          []Step
	ClientID       string
	AuthURL        string
	RequestURI     string
	ExpiresIn      int
	CodeVerifier   string
	State          string
	Nonce          string
	TokenEndpoint  string
	ASIssuer       string
	Token          *tokenResponse
	Credentials    []string
	Validation     *credentialValidation
	SDVerification *credentialValidation
	FullCheck      []fullCheckRow
	Exchanges      []HTTPExchange
}

// fullCheckRow is one credential's result in full-check mode.
type fullCheckRow struct {
	CredentialID string
	Valid        bool
	Reason       string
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
	credCfg, ok := issuer.CredentialConfigurationsSupported[cfg.credConfigID]
	if !ok {
		return res, res.fail("Discover credential issuer",
			fmt.Errorf("credential %q is not in credential_configurations_supported", cfg.credConfigID))
	}
	if credCfg.Scope == "" {
		return res, res.fail("Discover credential issuer",
			fmt.Errorf("credential %q has no scope in its configuration; cannot build a scope-based request", cfg.credConfigID))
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
	res.ASIssuer = asMeta.Issuer
	res.TokenEndpoint = asMeta.TokenEndpoint
	if alias := asMeta.MTLSEndpointAliases.TokenEndpoint; alias != "" {
		res.TokenEndpoint = alias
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

	// 5. private_key_jwt client assertion (also used to sign the request object).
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

	// 6. Build the authorization request, wrap it in a signed request object
	// (JAR, RFC 9101), and push it.
	//
	// OID4VCI lets the wallet request a credential either through RAR
	// (authorization_details) or through a scope. This issuer expects the
	// credential's own scope from credential_configurations_supported (e.g.
	// "happy-path-credential"), alongside the base "openid" scope.
	scope := strings.TrimSpace(cfg.scope + " " + credCfg.Scope)
	if cfg.fullCheck {
		// Full check authorizes for every credential's scope, so a single token
		// can mint (or be rejected for) each credential in turn.
		scope = allCredentialScopes(cfg.scope, issuer)
	}
	if res.State, err = randomToken(16); err != nil {
		return res, res.fail("Pushed Authorization Request (PAR)", err)
	}
	if res.Nonce, err = randomToken(16); err != nil {
		return res, res.fail("Pushed Authorization Request (PAR)", err)
	}

	params := map[string]string{
		"response_type":         "code",
		"client_id":             cfg.clientID,
		"redirect_uri":          cfg.redirectURI,
		"scope":                 scope,
		"code_challenge":        p.challenge,
		"code_challenge_method": p.method,
		"state":                 res.State,
		"nonce":                 res.Nonce,
	}
	if cfg.prompt != "" {
		params["prompt"] = cfg.prompt
	}
	if cfg.responseMode != "" {
		params["response_mode"] = cfg.responseMode
	}
	requestObject, err := signRequestObject(cfg.clientID, asMeta.Issuer, key, alg, cfg.kid, params)
	if err != nil {
		return res, res.fail("Pushed Authorization Request (PAR)", err)
	}

	// The authorization parameters (including client_id) live inside the signed
	// request object; the body carries that JWT plus the client authentication.
	form := url.Values{}
	form.Set("request", requestObject)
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
		Field{"scope", scope},
		Field{"redirect_uri", cfg.redirectURI},
		Field{"state", res.State},
		Field{"nonce", res.Nonce},
		Field{"request object (JAR)", requestObject},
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

// exchangeCode swaps an authorization code for an access token at the (mTLS)
// token endpoint, authenticating with private_key_jwt and proving PKCE with the
// code_verifier. It always returns a non-nil *FlowResult so partial progress is
// visible on failure. The token response may carry credential_identifiers.
func exchangeCode(ctx context.Context, cfg config, code, codeVerifier, tokenEndpoint, asIssuer string) (*FlowResult, error) {
	res := &FlowResult{}
	lg := newHTTPLog()
	defer func() { res.Exchanges = lg.snapshot() }()

	if code == "" {
		return res, res.fail("Token exchange", fmt.Errorf("no authorization code to exchange"))
	}
	if tokenEndpoint == "" {
		return res, res.fail("Token exchange", fmt.Errorf("no token endpoint known (run the authorization flow first)"))
	}

	// mTLS transport (cert-bound access token) + signing key for client auth.
	mtlsTransport, err := loadTLSTransport(cfg.transportCertPath, cfg.transportKeyPath)
	if err != nil {
		return res, res.fail("Load client certificates", err)
	}
	mtlsClient := newLoggingClient(mtlsTransport, lg)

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
		audience = asIssuer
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

	// No client_id form field: the client is identified by the private_key_jwt
	// assertion (iss/sub), and this AS rejects a redundant client_id.
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", cfg.redirectURI)
	form.Set("code_verifier", codeVerifier)
	form.Set("client_assertion_type", clientAssertionType)
	form.Set("client_assertion", assertion)

	res.ok("DPoP proof (RFC 9449)",
		Field{"htm", "POST"},
		Field{"htu", tokenEndpoint},
		Field{"alg", alg},
	)

	tok, err := postToken(ctx, mtlsClient, tokenEndpoint, form, key, alg)
	if err != nil {
		return res, res.fail("Token exchange", err)
	}
	res.Token = tok

	fields := []Field{
		Field{"endpoint", tokenEndpoint},
		Field{"token_type", tok.TokenType},
		Field{"expires_in", fmt.Sprintf("%d seconds", tok.ExpiresIn)},
		Field{"scope", tok.Scope},
		Field{"access_token", tok.AccessToken},
	}
	if tok.CNonce != "" {
		fields = append(fields, Field{"c_nonce", tok.CNonce})
	}
	if ids := tok.credentialIdentifiers(); len(ids) > 0 {
		fields = append(fields, Field{"credential_identifiers", strings.Join(ids, ", ")})
	}
	res.ok("Token exchange", fields...)
	return res, nil
}

// requestCredential completes OID4VCI: it fetches a fresh c_nonce, builds a
// holder-bound JWT proof over it, and POSTs it with the access token to the
// Credential Endpoint to receive the credential. credentialIdentifier, when
// present (from the token response), names the credential; otherwise the
// credential_configuration_id is used.
func requestCredential(ctx context.Context, cfg config, accessToken, tokenType, credentialIdentifier string) (*FlowResult, error) {
	res := &FlowResult{}
	lg := newHTTPLog()
	defer func() { res.Exchanges = lg.snapshot() }()

	// Default verdict: every verification step fails until a presentation is
	// actually built and verified below. This keeps the §7.3 table on screen
	// even when issuance fails before a credential is produced.
	res.SDVerification = notRunSDVerification("not reached — no credential was issued to verify")

	if accessToken == "" {
		return res, res.fail("Credential request", fmt.Errorf("no access token (run the token exchange first)"))
	}

	// 1. Discover the credential issuer's endpoints.
	metaClient := newLoggingClient(nil, lg)
	var issuer IssuerMetadata
	if err := fetchJSON(ctx, metaClient, cfg.issuerMetadataURL, &issuer); err != nil {
		return res, res.fail("Discover credential issuer", err)
	}
	if issuer.CredentialEndpoint == "" {
		return res, res.fail("Discover credential issuer", fmt.Errorf("metadata has no credential_endpoint"))
	}
	credCfg, ok := issuer.CredentialConfigurationsSupported[cfg.credConfigID]
	if !ok {
		return res, res.fail("Discover credential issuer",
			fmt.Errorf("credential %q is not in credential_configurations_supported", cfg.credConfigID))
	}
	res.ok("Discover credential issuer",
		Field{"credential_issuer", issuer.CredentialIssuer},
		Field{"credential_endpoint", issuer.CredentialEndpoint},
		Field{"nonce_endpoint", issuer.NonceEndpoint},
	)

	mtlsTransport, err := loadTLSTransport(cfg.transportCertPath, cfg.transportKeyPath)
	if err != nil {
		return res, res.fail("Load client certificates", err)
	}
	mtlsClient := newLoggingClient(mtlsTransport, lg)

	// The DPoP key (the signing key) sender-constrains every token-bearing call.
	dpopKey, dpopAlg := mustSigningKey(cfg), signingAlg(cfg)

	// 2. Fresh c_nonce from the Nonce Endpoint (§7).
	if issuer.NonceEndpoint == "" {
		return res, res.fail("Get c_nonce", fmt.Errorf("metadata has no nonce_endpoint"))
	}
	cNonce, err := getNonce(ctx, mtlsClient, issuer.NonceEndpoint, accessToken, tokenType, dpopKey, dpopAlg)
	if err != nil {
		return res, res.fail("Get c_nonce", err)
	}
	res.ok("Get c_nonce", Field{"c_nonce", cNonce})

	// 3. Holder key + JWT proof (Appendix F.1). The proof alg must be one the
	// configuration accepts; the holder key is a fresh EC key for ES256.
	proofAlg := "ES256"
	if pt, ok := credCfg.ProofTypesSupported["jwt"]; ok && len(pt.ProofSigningAlgValuesSupported) > 0 &&
		!contains(pt.ProofSigningAlgValuesSupported, proofAlg) {
		proofAlg = pt.ProofSigningAlgValuesSupported[0]
	}
	holderKey, err := newHolderKey()
	if err != nil {
		return res, res.fail("Build JWT proof", err)
	}
	proof, err := signCredentialProof(holderKey, proofAlg, cfg.clientID, issuer.CredentialIssuer, cNonce)
	if err != nil {
		return res, res.fail("Build JWT proof", err)
	}
	res.ok("Build JWT proof",
		Field{"typ", "openid4vci-proof+jwt"},
		Field{"alg", proofAlg},
		Field{"aud", issuer.CredentialIssuer},
		Field{"nonce", cNonce},
		Field{"proof", proof},
	)

	// 4. Build and POST the credential request (§8.2).
	body := map[string]any{"proofs": map[string]any{"jwt": []string{proof}}}
	if credentialIdentifier != "" {
		body["credential_identifier"] = credentialIdentifier
	} else {
		body["credential_configuration_id"] = cfg.credConfigID
	}
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return res, res.fail("Credential request", err)
	}

	cred, err := postCredential(ctx, mtlsClient, issuer.CredentialEndpoint, accessToken, tokenType, bodyJSON, dpopKey, dpopAlg)
	if err != nil {
		return res, res.fail("Credential request", err)
	}
	res.Credentials = cred.issued()
	if len(res.Credentials) > 0 {
		v := validateCredential(res.Credentials[0], holderKey)
		res.Validation = &v
		// §7.1/§7.3: build a Holder presentation (SD-JWT+KB) and run the full
		// Verifier procedure over it, then record the per-step verdict.
		verifyIssuedPresentation(ctx, metaClient, res, res.Credentials[0], holderKey, proofAlg, issuer.CredentialIssuer)
	}

	fields := []Field{
		Field{"endpoint", issuer.CredentialEndpoint},
		Field{"authorization", tokenType + " " + accessToken},
	}
	if cred.TransactionID != "" {
		fields = append(fields, Field{"transaction_id (deferred)", cred.TransactionID})
	}
	for i, c := range res.Credentials {
		fields = append(fields, Field{fmt.Sprintf("credential[%d]", i), c})
	}
	if len(res.Credentials) == 0 && cred.TransactionID == "" {
		fields = append(fields, Field{"note", "no credential or transaction_id returned"})
	}
	res.ok("Credential request", fields...)
	return res, nil
}

// verifyIssuedPresentation acts as the Verifier (§7.1/§7.3): it resolves the
// issuer's key, has the Holder build an SD-JWT+KB presentation bound to a fresh
// nonce and a verifier audience, runs the full verification, and appends the
// per-step verdict as a flow step. It never aborts the flow.
func verifyIssuedPresentation(ctx context.Context, client *http.Client, res *FlowResult, raw string, holderKey crypto.Signer, holderAlg, credentialIssuer string) {
	iss, kid := issuerRefs(strings.Split(strings.TrimSpace(raw), "~")[0])

	issuerKey, keyErr := resolveIssuerKey(ctx, client, iss, kid)

	// The Holder presents to a Verifier: bind the KB-JWT to a fresh nonce and
	// the verifier's audience, then verify with those same expected values.
	verifierNonce, _ := randomToken(16)
	verifierAud := credentialIssuer // stand-in verifier identifier for the demo
	pres, err := buildPresentation(raw, holderKey, holderAlg, verifierAud, verifierNonce)
	if err != nil {
		res.fail("SD-JWT verification (§7.3)", fmt.Errorf("build presentation: %w", err))
		return
	}

	v := verifySDJWT(pres, sdVerifyOptions{
		IssuerKey:         issuerKey,
		RequireKeyBinding: true,
		ExpectedAudience:  verifierAud,
		ExpectedNonce:     verifierNonce,
		IatLeeway:         5 * time.Minute,
	})

	// Prepend the issuer-key resolution as a verification step so it shows in
	// the verdict table.
	keyCheck := credentialCheck{
		Name:     "Issuer key resolved",
		OK:       keyErr == nil,
		Detail:   errOr(keyErr, "resolved from jwt-vc-issuer metadata"),
		Expected: "a public key published at <iss>/.well-known/jwt-vc-issuer",
	}
	checks := append([]credentialCheck{keyCheck}, v.Checks...)
	res.SDVerification = &credentialValidation{Valid: v.Valid, Checks: checks}
}

// mustSigningKey loads the signing key (used as the DPoP key); on error it
// returns nil and the DPoP step surfaces the failure.
func mustSigningKey(cfg config) crypto.Signer {
	key, err := loadPrivateKey(cfg.signingKeyPath)
	if err != nil {
		return nil
	}
	return key
}

// signingAlg returns the configured signing alg or the key's default.
func signingAlg(cfg config) string {
	if cfg.alg != "" {
		return cfg.alg
	}
	if key, err := loadPrivateKey(cfg.signingKeyPath); err == nil {
		if alg, err := defaultAlg(key); err == nil {
			return alg
		}
	}
	return "PS256"
}

// allCredentialScopes joins the base scope with every credential's scope from
// the issuer metadata (deduped, sorted) for full-check authorization.
func allCredentialScopes(base string, issuer IssuerMetadata) string {
	seen := map[string]bool{}
	var scopes []string
	if base != "" {
		scopes = append(scopes, base)
		seen[base] = true
	}
	var ids []string
	for id := range issuer.CredentialConfigurationsSupported {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		s := issuer.CredentialConfigurationsSupported[id].Scope
		if s != "" && !seen[s] {
			seen[s] = true
			scopes = append(scopes, s)
		}
	}
	return strings.Join(scopes, " ")
}

// runFullCheck attempts issuance for every credential the issuer offers, using
// the one access token, and records whether each results in a valid credential.
func runFullCheck(ctx context.Context, cfg config, accessToken, tokenType string) (*FlowResult, error) {
	res := &FlowResult{}
	lg := newHTTPLog()
	defer func() { res.Exchanges = lg.snapshot() }()

	metaClient := newLoggingClient(nil, lg)
	var issuer IssuerMetadata
	if err := fetchJSON(ctx, metaClient, cfg.issuerMetadataURL, &issuer); err != nil {
		return res, res.fail("Discover credential issuer", err)
	}
	if issuer.CredentialEndpoint == "" || issuer.NonceEndpoint == "" {
		return res, res.fail("Discover credential issuer", fmt.Errorf("metadata missing credential_endpoint or nonce_endpoint"))
	}

	mtlsTransport, err := loadTLSTransport(cfg.transportCertPath, cfg.transportKeyPath)
	if err != nil {
		return res, res.fail("Load client certificates", err)
	}
	mtlsClient := newLoggingClient(mtlsTransport, lg)
	dpopKey, dpopAlg := mustSigningKey(cfg), signingAlg(cfg)

	var ids []string
	for id := range issuer.CredentialConfigurationsSupported {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	valid := 0
	for _, id := range ids {
		row := fullCheckRow{CredentialID: id}

		nonce, err := getNonce(ctx, mtlsClient, issuer.NonceEndpoint, accessToken, tokenType, dpopKey, dpopAlg)
		if err != nil {
			row.Reason = "nonce: " + briefReason(err)
			res.FullCheck = append(res.FullCheck, row)
			continue
		}
		holderKey, err := newHolderKey()
		if err != nil {
			row.Reason = "key: " + err.Error()
			res.FullCheck = append(res.FullCheck, row)
			continue
		}
		proof, err := signCredentialProof(holderKey, "ES256", cfg.clientID, issuer.CredentialIssuer, nonce)
		if err != nil {
			row.Reason = "proof: " + err.Error()
			res.FullCheck = append(res.FullCheck, row)
			continue
		}
		body, _ := json.Marshal(map[string]any{
			"credential_configuration_id": id,
			"proofs":                      map[string]any{"jwt": []string{proof}},
		})
		cred, err := postCredential(ctx, mtlsClient, issuer.CredentialEndpoint, accessToken, tokenType, body, dpopKey, dpopAlg)
		if err != nil {
			row.Reason = briefReason(err)
			res.FullCheck = append(res.FullCheck, row)
			continue
		}
		issued := cred.issued()
		if len(issued) == 0 {
			row.Reason = "no credential in response"
			res.FullCheck = append(res.FullCheck, row)
			continue
		}
		v := validateCredential(issued[0], holderKey)
		row.Valid = v.Valid
		row.Reason = validationReason(v)
		if v.Valid {
			valid++
		}
		res.FullCheck = append(res.FullCheck, row)
	}

	res.ok("Full credential check",
		Field{"checked", fmt.Sprintf("%d credentials", len(ids))},
		Field{"valid", fmt.Sprintf("%d", valid)},
		Field{"invalid", fmt.Sprintf("%d", len(ids)-valid)},
	)
	return res, nil
}

// briefReason turns a verbose endpoint error into a short reason (OAuth error
// code when present, otherwise a trimmed message).
func briefReason(err error) string {
	if code, _ := parseEndpointError(err.Error()); code != "" {
		return code
	}
	msg := err.Error()
	if i := strings.IndexByte(msg, ':'); i > 0 && i < 32 {
		return strings.TrimSpace(msg[:i])
	}
	if len(msg) > 40 {
		return msg[:40] + "…"
	}
	return msg
}

// validationReason returns the first failing check, or "valid".
func validationReason(v credentialValidation) string {
	for _, c := range v.Checks {
		if !c.OK {
			return c.Name + " (" + c.Detail + ")"
		}
	}
	return "valid"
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
	if res.SDVerification != nil {
		verdict := "VALID"
		if !res.SDVerification.Valid {
			verdict = "INVALID"
		}
		fmt.Fprintf(w, "SD-JWT presentation verification (§7.1/§7.3) — %s\n", verdict)
		for _, c := range res.SDVerification.Checks {
			mark := "PASS"
			if !c.OK {
				mark = "FAIL"
			}
			fmt.Fprintf(w, "  [%s] %s\n        actual:   %s\n        expected: %s\n", mark, c.Name, c.Detail, c.Expected)
		}
		fmt.Fprintln(w)
	}
	if res.AuthURL != "" {
		fmt.Fprintln(w, "Open this URL in the browser to authenticate:")
		fmt.Fprintln(w, " ", res.AuthURL)
	}
}
