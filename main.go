package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const defaultIssuerMetadataURL = "https://vci.ci.raidiam.io/.well-known/openid-credential-issuer"

const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

const (
	defaultSigningCertPath   = "Certs/signing.pem"
	defaultSigningKeyPath    = "Certs/signing.key"
	defaultTransportCertPath = "Certs/transport.pem"
	defaultTransportKeyPath  = "Certs/transport.key"
)

// Static deployment defaults so the web UI runs with just `go run . -serve`.
const (
	// defaultClientID is the OpenID Federation RP entity identifier (not the
	// bare cert CN/UUID, which the AS does not recognise).
	defaultClientID    = "https://rp.pr-4194.ci.raidiam.io/openid_relying_party/9690ef9c-3276-4376-b691-9b965bb7b1c4"
	defaultRedirectURI = "http://localhost:14000"
	defaultServeAddr   = ":14000"
)

// IssuerMetadata is the OpenID4VCI Credential Issuer Metadata document
// served at /.well-known/openid-credential-issuer.
type IssuerMetadata struct {
	CredentialIssuer                  string                             `json:"credential_issuer"`
	AuthorizationServers              []string                           `json:"authorization_servers"`
	CredentialEndpoint                string                             `json:"credential_endpoint"`
	NonceEndpoint                     string                             `json:"nonce_endpoint"`
	DeferredCredentialEndpoint        string                             `json:"deferred_credential_endpoint"`
	NotificationEndpoint              string                             `json:"notification_endpoint"`
	CredentialConfigurationsSupported map[string]CredentialConfiguration `json:"credential_configurations_supported"`
}

// CredentialConfiguration describes a single credential the issuer offers.
type CredentialConfiguration struct {
	Format                               string               `json:"format"`
	Scope                                string               `json:"scope"`
	VCT                                  string               `json:"vct"`
	CryptographicBindingMethodsSupported []string             `json:"cryptographic_binding_methods_supported"`
	CredentialSigningAlgValuesSupported  []string             `json:"credential_signing_alg_values_supported"`
	ProofTypesSupported                  map[string]ProofType `json:"proof_types_supported"`
	KeyAttestationsRequired              json.RawMessage      `json:"key_attestations_required,omitempty"`
}

// ProofType describes the proof types (e.g. "jwt") a configuration accepts.
type ProofType struct {
	ProofSigningAlgValuesSupported []string `json:"proof_signing_alg_values_supported"`
}

// ASMetadata is the (subset of the) OAuth 2.0 Authorization Server Metadata
// document served at /.well-known/oauth-authorization-server (or
// /.well-known/openid-configuration).
type ASMetadata struct {
	Issuer                                string              `json:"issuer"`
	PushedAuthorizationRequestEndpoint    string              `json:"pushed_authorization_request_endpoint"`
	AuthorizationEndpoint                 string              `json:"authorization_endpoint"`
	TokenEndpoint                         string              `json:"token_endpoint"`
	CodeChallengeMethodsSupported         []string            `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported     []string            `json:"token_endpoint_auth_methods_supported"`
	TLSClientCertificateBoundAccessTokens bool                `json:"tls_client_certificate_bound_access_tokens"`
	MTLSEndpointAliases                   mtlsEndpointAliases `json:"mtls_endpoint_aliases"`
}

// mtlsEndpointAliases holds the mutual-TLS variants of the AS endpoints, used
// when the deployment issues certificate-bound access tokens.
type mtlsEndpointAliases struct {
	TokenEndpoint                      string `json:"token_endpoint"`
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint"`
}

type config struct {
	issuerMetadataURL string
	clientID          string
	signingCertPath   string
	signingKeyPath    string
	transportCertPath string
	transportKeyPath  string
	kid               string
	redirectURI       string
	credConfigID      string
	scope             string
	audience          string
	alg               string
	prompt            string
	responseMode      string
	fullCheck         bool
}

func main() {
	cfg := config{}
	var (
		serve bool
		addr  string
	)
	flag.BoolVar(&serve, "serve", false, "run the web UI instead of the one-shot CLI")
	flag.StringVar(&addr, "addr", defaultServeAddr, "address for the web UI to listen on")
	flag.StringVar(&cfg.issuerMetadataURL, "issuer-metadata-url", defaultIssuerMetadataURL, "credential issuer metadata URL")
	flag.StringVar(&cfg.clientID, "client-id", defaultClientID, "OAuth client_id; for OpenID Federation this is the full RP entity identifier URL (empty falls back to the signing certificate CommonName, which is only the bare <uuid>)")
	flag.StringVar(&cfg.signingCertPath, "signing-cert", defaultSigningCertPath, "client signing certificate PEM (client_id source)")
	flag.StringVar(&cfg.signingKeyPath, "signing-key", defaultSigningKeyPath, "client signing key PEM (signs private_key_jwt)")
	flag.StringVar(&cfg.transportCertPath, "transport-cert", defaultTransportCertPath, "client transport certificate PEM (mTLS)")
	flag.StringVar(&cfg.transportKeyPath, "transport-key", defaultTransportKeyPath, "client transport key PEM (mTLS)")
	flag.StringVar(&cfg.kid, "kid", "", "key id (kid) header for the client assertion (optional)")
	flag.StringVar(&cfg.redirectURI, "redirect-uri", defaultRedirectURI, "redirect_uri registered for the client")
	flag.StringVar(&cfg.credConfigID, "credential", "happy-path-credential", "credential_configuration_id to request")
	flag.StringVar(&cfg.scope, "scope", "openid", "OAuth scope")
	flag.StringVar(&cfg.audience, "aud", "", "client assertion audience (default: authorization server issuer)")
	flag.StringVar(&cfg.alg, "alg", "", "client assertion signing alg, PS256/RS256/ES256 (default: from key type)")
	flag.StringVar(&cfg.prompt, "prompt", "", "OIDC prompt value; empty (default) reuses the existing login session, 'login' forces re-authentication each flow")
	flag.StringVar(&cfg.responseMode, "response-mode", "query", "OAuth response_mode for the authorization response (query keeps the code in the redirect URL; empty to omit)")
	flag.Parse()

	if serve {
		if cfg.redirectURI == "" {
			cfg.redirectURI = defaultCallbackURL(addr)
		}
		if err := startServer(addr, cfg); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	if cfg.redirectURI == "" {
		fmt.Fprintln(os.Stderr, "error: -redirect-uri is required (or use -serve for the web UI)")
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// defaultCallbackURL derives the local callback URL from the listen address.
func defaultCallbackURL(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		port = "8080"
	}
	return "http://localhost:" + port + "/callback"
}

func run(ctx context.Context, cfg config) error {
	res, err := buildAuthorization(ctx, cfg, "")
	printSteps(os.Stdout, res)
	return err
}

// fetchASMetadata loads the authorization server metadata, trying the OAuth and
// then the OpenID Connect well-known locations.
func fetchASMetadata(ctx context.Context, client *http.Client, issuer string) (*ASMetadata, error) {
	issuer = strings.TrimRight(issuer, "/")
	candidates := []string{
		issuer + "/.well-known/oauth-authorization-server",
		issuer + "/.well-known/openid-configuration",
	}
	var lastErr error
	for _, u := range candidates {
		var m ASMetadata
		if err := fetchJSON(ctx, client, u, &m); err != nil {
			lastErr = err
			continue
		}
		if m.PushedAuthorizationRequestEndpoint == "" {
			lastErr = fmt.Errorf("%s has no pushed_authorization_request_endpoint", u)
			continue
		}
		if m.AuthorizationEndpoint == "" {
			lastErr = fmt.Errorf("%s has no authorization_endpoint", u)
			continue
		}
		return &m, nil
	}
	return nil, lastErr
}

// fetchJSON does a GET over the given client and decodes a JSON response into v.
func fetchJSON(ctx context.Context, client *http.Client, rawURL string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch %s: unexpected status %s", rawURL, resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		return fmt.Errorf("decode %s: %w", rawURL, err)
	}
	return nil
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func contains(s []string, want string) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}
