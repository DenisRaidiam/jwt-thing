package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// stubRT returns a canned response and echoes nothing.
type stubRT struct{ status int }

func (s stubRT) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: s.status,
		Status:     "201 Created",
		Body:       io.NopCloser(strings.NewReader(`{"request_uri":"urn:x","expires_in":90}`)),
		Header:     make(http.Header),
	}, nil
}

func TestLoggingTransportCapturesBodies(t *testing.T) {
	lg := newHTTPLog()
	client := newLoggingClient(stubRT{status: 201}, lg)

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost,
		"https://example/request", strings.NewReader("client_id=abc&scope=openid"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	// Body must still be readable by the caller after logging.
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "request_uri") {
		t.Fatalf("response body not preserved: %q", body)
	}

	ex := lg.snapshot()
	if len(ex) != 1 {
		t.Fatalf("want 1 exchange, got %d", len(ex))
	}
	if ex[0].ReqBody != "client_id=abc&scope=openid" {
		t.Errorf("request body not captured: %q", ex[0].ReqBody)
	}
	if !strings.Contains(ex[0].RespBody, "request_uri") {
		t.Errorf("response body not captured: %q", ex[0].RespBody)
	}
	if ex[0].StatusCode != 201 {
		t.Errorf("status not captured: %d", ex[0].StatusCode)
	}
}
