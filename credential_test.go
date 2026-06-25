package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCredentialResponseIssued(t *testing.T) {
	// 1.0 shape: credentials array of envelopes.
	var r1 credentialResponse
	json.Unmarshal([]byte(`{"credentials":[{"credential":"sd-jwt-AAA"},{"credential":"sd-jwt-BBB"}]}`), &r1)
	if got := r1.issued(); len(got) != 2 || got[0] != "sd-jwt-AAA" || got[1] != "sd-jwt-BBB" {
		t.Errorf("issued() = %v, want [sd-jwt-AAA sd-jwt-BBB]", got)
	}
	// Older shape: single credential string.
	var r2 credentialResponse
	json.Unmarshal([]byte(`{"credential":"sd-jwt-CCC"}`), &r2)
	if got := r2.issued(); len(got) != 1 || got[0] != "sd-jwt-CCC" {
		t.Errorf("issued() = %v, want [sd-jwt-CCC]", got)
	}
}

func TestSignCredentialProof(t *testing.T) {
	key, err := newHolderKey()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signCredentialProof(key, "ES256", "client-1", "https://vci.example", "nonce-xyz")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("proof is not a compact JWS: %d segments", len(parts))
	}
	dec := func(s string) map[string]any {
		b, _ := base64.RawURLEncoding.DecodeString(s)
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	h := dec(parts[0])
	if h["typ"] != "openid4vci-proof+jwt" || h["alg"] != "ES256" {
		t.Errorf("header = %v, want typ openid4vci-proof+jwt / alg ES256", h)
	}
	if _, ok := h["jwk"]; !ok {
		t.Errorf("header missing jwk (holder public key)")
	}
	c := dec(parts[1])
	if c["aud"] != "https://vci.example" || c["nonce"] != "nonce-xyz" || c["iss"] != "client-1" {
		t.Errorf("claims = %v", c)
	}
}

func TestRenderCredentialPage(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Credential request",
		Steps: []Step{{Title: "Credential request", Status: stepOK}},
		Credentials: []credentialView{
			{Raw: "eyJ.sd-jwt.vc~WyJzYWx0Il0", Payload: `{"vct":"x"}`},
		},
	})
	body := rec.Body.String()
	for _, want := range []string{"Credential 1 (SD-JWT VC)", "eyJ.sd-jwt.vc", "issuer JWT payload"} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered credential page missing %q", want)
		}
	}
}

// makeSDJWT builds a minimal unsigned SD-JWT VC with the given payload claims.
func makeSDJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"vc+sd-jwt","alg":"ES256"}`))
	pb, _ := json.Marshal(payload)
	pl := base64.RawURLEncoding.EncodeToString(pb)
	return hdr + "." + pl + ".sig~"
}

func TestValidateCredentialValid(t *testing.T) {
	key, _ := newHolderKey()
	jwk, _ := publicJWK(key)
	raw := makeSDJWT(t, map[string]any{
		"vct": "https://creds.example/demo",
		"iss": "https://vci.example",
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"cnf": map[string]any{"jwk": jwk},
	})
	v := validateCredential(raw, key)
	if !v.Valid {
		t.Fatalf("expected valid, got checks: %+v", v.Checks)
	}
}

func TestValidateCredentialWrongKey(t *testing.T) {
	key, _ := newHolderKey()
	other, _ := newHolderKey()
	otherJWK, _ := publicJWK(other) // bound to a different key
	raw := makeSDJWT(t, map[string]any{
		"vct": "x", "iss": "y",
		"cnf": map[string]any{"jwk": otherJWK},
	})
	v := validateCredential(raw, key)
	if v.Valid {
		t.Fatalf("expected invalid (key mismatch), got valid")
	}
}

func TestValidateCredentialExpired(t *testing.T) {
	key, _ := newHolderKey()
	jwk, _ := publicJWK(key)
	raw := makeSDJWT(t, map[string]any{
		"vct": "x", "iss": "y",
		"exp": float64(time.Now().Add(-time.Hour).Unix()),
		"cnf": map[string]any{"jwk": jwk},
	})
	if validateCredential(raw, key).Valid {
		t.Fatalf("expected invalid (expired), got valid")
	}
}

func TestRenderVerdictPages(t *testing.T) {
	s := newServer(config{})
	for _, tc := range []struct {
		valid bool
		want  string
	}{
		{true, "CREDENTIAL VALID"},
		{false, "CREDENTIAL INVALID"},
	} {
		rec := httptest.NewRecorder()
		s.render(rec, pageData{
			Title: "Credential request",
			Validation: &credentialValidation{Valid: tc.valid, Checks: []credentialCheck{
				{Name: "Bound to proof key (cnf)", OK: tc.valid, Detail: "found", Expected: "cnf.jwk equals the proof key"},
			}},
		})
		if body := rec.Body.String(); !strings.Contains(body, tc.want) {
			t.Errorf("valid=%v page missing %q", tc.valid, tc.want)
		}
	}

	// The invalid page must include the explanatory table.
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Credential request",
		Validation: &credentialValidation{Valid: false, Checks: []credentialCheck{
			{Name: "Bound to proof key (cnf)", OK: false, Detail: "cnf.jwk does NOT match", Expected: "cnf.jwk equals the proof key"},
		}},
	})
	for _, want := range []string{"What a valid credential has", "cnf.jwk does NOT match", "cnf.jwk equals the proof key"} {
		if body := rec.Body.String(); !strings.Contains(body, want) {
			t.Errorf("invalid page table missing %q", want)
		}
	}
}

func TestRenderCredentialHeader(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{Title: "Token exchange", Credential: "credential-7"})
	body := rec.Body.String()
	for _, want := range []string{"Checking credential:", "credential-7"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing credential header %q", want)
		}
	}
	// No banner when no credential is set (e.g. the home page).
	rec2 := httptest.NewRecorder()
	s.render(rec2, pageData{Title: "Choose a credential"})
	if strings.Contains(rec2.Body.String(), "Checking credential:") {
		t.Errorf("home page should not show the credential header")
	}
}

func TestRenderFullCheckPage(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Full credential check",
		FullCheck: []fullCheckRow{
			{CredentialID: "happy-path-credential", Valid: true, Reason: "valid"},
			{CredentialID: "credential-12", Valid: false, Reason: "invalid_proof"},
		},
	})
	body := rec.Body.String()
	for _, want := range []string{"1 / 2 VALID", "happy-path-credential", "credential-12", "invalid_proof", "&#10003; valid", "&#10007; invalid"} {
		if !strings.Contains(body, want) {
			t.Errorf("full-check page missing %q", want)
		}
	}
}

func TestParseEndpointError(t *testing.T) {
	msg := `credential endpoint returned 400: {"error":"invalid_proof","error_description":"invalid_proof: a key attestation is required but was not provided"}`
	code, desc := parseEndpointError(msg)
	if code != "invalid_proof" {
		t.Errorf("code = %q, want invalid_proof", code)
	}
	if desc != "a key attestation is required but was not provided" {
		t.Errorf("desc = %q (should be brief, prefix stripped)", desc)
	}
	// Non-JSON errors yield no code.
	if c, _ := parseEndpointError("dial tcp: no such host"); c != "" {
		t.Errorf("expected empty code for non-JSON error, got %q", c)
	}
}

func TestDecodeSDJWT(t *testing.T) {
	// header {"typ":"vc+sd-jwt"} . payload {"vct":"demo"} . sig ~ disclosure ["s","name","Al"]
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"vc+sd-jwt","alg":"ES256"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(`{"vct":"demo","cnf":{"jwk":{}}}`))
	disc := base64.RawURLEncoding.EncodeToString([]byte(`["salt","name","Alice"]`))
	raw := hdr + "." + pl + ".sig~" + disc + "~"

	d := decodeSDJWT(raw)
	if !strings.Contains(d.Header, "vc+sd-jwt") {
		t.Errorf("header not decoded: %q", d.Header)
	}
	if !strings.Contains(d.Payload, "cnf") {
		t.Errorf("payload not decoded (cnf binding missing): %q", d.Payload)
	}
	if len(d.Disclosures) != 1 || !strings.Contains(d.Disclosures[0], "Alice") {
		t.Errorf("disclosures = %v", d.Disclosures)
	}
}
