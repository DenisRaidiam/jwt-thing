package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// HTTPExchange is a single request/response pair captured during the flow.
type HTTPExchange struct {
	Method     string
	URL        string
	ReqBody    string
	Status     string
	StatusCode int
	RespBody   string
	Err        string
	DurationMS int64
}

// httpLog collects HTTP exchanges and mirrors each to the terminal.
type httpLog struct {
	mu      sync.Mutex
	entries []HTTPExchange
}

func newHTTPLog() *httpLog { return &httpLog{} }

func (l *httpLog) add(ex HTTPExchange) {
	l.mu.Lock()
	l.entries = append(l.entries, ex)
	l.mu.Unlock()

	status := ex.Status
	if ex.Err != "" {
		status = "ERROR: " + ex.Err
	}
	log.Printf("\n--- HTTP %s %s (%dms) -> %s\n  request body:\n%s\n  response body:\n%s\n",
		ex.Method, ex.URL, ex.DurationMS, status,
		indent(prettyBody(ex.ReqBody)), indent(prettyBody(ex.RespBody)))
}

func (l *httpLog) snapshot() []HTTPExchange {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]HTTPExchange, len(l.entries))
	copy(out, l.entries)
	return out
}

// loggingTransport wraps a RoundTripper, recording request and response bodies.
type loggingTransport struct {
	base http.RoundTripper
	lg   *httpLog
}

func (t *loggingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var reqBody string
	if req.GetBody != nil {
		if rc, err := req.GetBody(); err == nil {
			b, _ := io.ReadAll(rc)
			rc.Close()
			reqBody = string(b)
		}
	}

	start := time.Now()
	resp, err := t.base.RoundTrip(req)
	ex := HTTPExchange{
		Method:     req.Method,
		URL:        req.URL.String(),
		ReqBody:    reqBody,
		DurationMS: time.Since(start).Milliseconds(),
	}
	if err != nil {
		ex.Err = err.Error()
		t.lg.add(ex)
		return resp, err
	}

	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(respBody))
	ex.Status = resp.Status
	ex.StatusCode = resp.StatusCode
	ex.RespBody = string(respBody)
	t.lg.add(ex)
	return resp, nil
}

// newLoggingClient builds an HTTP client that logs every exchange to lg.
func newLoggingClient(base http.RoundTripper, lg *httpLog) *http.Client {
	if base == nil {
		base = insecureTransport()
	}
	return &http.Client{
		Transport: &loggingTransport{base: base, lg: lg},
		Timeout:   60 * time.Second,
	}
}

// prettyBody formats a JSON or form-encoded body for readable display.
func prettyBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	if s[0] == '{' || s[0] == '[' {
		var buf bytes.Buffer
		if json.Indent(&buf, []byte(s), "", "  ") == nil {
			return buf.String()
		}
	}
	if strings.Contains(s, "=") {
		if vals, err := url.ParseQuery(s); err == nil {
			keys := make([]string, 0, len(vals))
			for k := range vals {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				b.WriteString(k)
				b.WriteString(": ")
				b.WriteString(strings.Join(vals[k], ", "))
				b.WriteByte('\n')
			}
			return strings.TrimRight(b.String(), "\n")
		}
	}
	return s
}

func indent(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = "    " + l
	}
	return strings.Join(lines, "\n")
}
