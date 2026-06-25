package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderStepsPage(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Authorization flow",
		Steps: []Step{
			{Title: "Discover credential issuer", Status: stepOK, Fields: []Field{
				{"credential_issuer", "https://vci.ci.raidiam.io"},
			}},
			{Title: "Discover authorization server", Status: stepError, Error: "boom"},
		},
		AuthURL: "https://auth.example/auth?client_id=abc&request_uri=urn:req:123",
	})

	body := rec.Body.String()
	for _, want := range []string{
		"1. Discover credential issuer",
		`badge ok`,
		"2. Discover authorization server",
		`badge error`,
		"boom",
		"Continue to authorization server",
		"request_uri=urn:req:123",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered page missing %q", want)
		}
	}
}

func TestRenderTokenPage(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Token exchange",
		Steps: []Step{{Title: "Token exchange", Status: stepOK}},
		Token: &tokenView{
			AccessToken:           "at-abc123",
			TokenType:             "Bearer",
			ExpiresIn:             300,
			Scope:                 "openid happy-path-credential",
			CredentialIdentifiers: []string{"cred-id-1", "cred-id-2"},
		},
	})

	body := rec.Body.String()
	for _, want := range []string{
		"Access token received.",
		"at-abc123",
		"Bearer",
		"credential_identifiers",
		"cred-id-1",
		"cred-id-2",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered token page missing %q", want)
		}
	}
}

func TestRenderChoicesPage(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Choose a credential and authorization server",
		Choices: &choicesView{
			CredentialIssuer: "https://vci.ci.raidiam.io",
			Servers: []string{
				"https://auth.bank1.ci.raidiam.io",
				"https://auth.bank2.ci.raidiam.io",
			},
			Credentials: []credentialChoice{
				{ID: "happy-path-credential", Format: "dc+sd-jwt"},
				{ID: "credential-1", Format: "jwt_vc_json"},
			},
		},
	})

	body := rec.Body.String()
	for _, want := range []string{
		`action="/authorize"`,
		`name="credential"`,
		"happy-path-credential",
		"jwt_vc_json",
		"auth.bank1.ci.raidiam.io",
		"auth.bank2.ci.raidiam.io",
		`name="as" value="https://auth.bank1.ci.raidiam.io"`,
		"Use this server",
		"I'm Feeling Lucky",
		"imFeelingLucky()",
		`id="wheel"`,
		`id="predictPick"`,        // prediction picker
		"confirmPrediction()",     // spin after predicting
		"You won!",                // win popup
		"Not this time",           // lose popup
		"Second guess",            // validity second-guess prompt
		"proceedLucky('valid')",   // proceed after guessing valid
		"proceedLucky('invalid')", // proceed after guessing invalid
	} {
		if !strings.Contains(body, want) {
			t.Errorf("choices page missing %q", want)
		}
	}
}

func TestRenderHTTPTraffic(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Authorization flow",
		Steps: []Step{{Title: "Pushed Authorization Request (PAR)", Status: stepOK}},
		Exchanges: []HTTPExchange{
			{
				Method: "POST", URL: "https://matls-auth.example/request",
				ReqBody: "client_id=abc&response_type=code",
				Status:  "201 Created", StatusCode: 201,
				RespBody: `{"request_uri":"urn:req:123","expires_in":60}`,
			},
		},
	})

	body := rec.Body.String()
	for _, want := range []string{
		"HTTP traffic (1)",
		"POST https://matls-auth.example/request",
		"client_id: abc", // form body pretty-printed
		"request_uri",    // JSON response pretty-printed
		`<span class="badge ok">201`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("traffic section missing %q", want)
		}
	}
}

func TestRenderCallbackPage(t *testing.T) {
	s := newServer(config{})
	rec := httptest.NewRecorder()
	s.render(rec, pageData{
		Title: "Authorization callback",
		Callback: &callbackView{
			Code:         "AUTHCODE",
			State:        "st8",
			Matched:      true,
			CodeVerifier: "verif",
			Nonce:        "nnc",
		},
	})

	body := rec.Body.String()
	for _, want := range []string{
		"Authorization code received",
		"AUTHCODE",
		"code_verifier",
		"verif",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("callback page missing %q", want)
		}
	}
}
