package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// parResponse is the Pushed Authorization Request response (RFC 9126).
type parResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

// pushAuthorizationRequest POSTs a form-encoded authorization request to the
// PAR endpoint over the given (mTLS) client and returns the issued request_uri.
func pushAuthorizationRequest(ctx context.Context, client *http.Client, endpoint string, form url.Values) (*parResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build PAR request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post PAR: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	// RFC 9126 mandates 201 Created on success; tolerate 200 as well.
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PAR endpoint returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	var pr parResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		return nil, fmt.Errorf("decode PAR response: %w (body: %s)", err, strings.TrimSpace(string(body)))
	}
	if pr.RequestURI == "" {
		return nil, fmt.Errorf("PAR response missing request_uri (body: %s)", strings.TrimSpace(string(body)))
	}
	return &pr, nil
}
