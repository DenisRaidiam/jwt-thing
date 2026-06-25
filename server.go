package main

import (
	"context"
	"html/template"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"
)

// session holds the per-request artefacts needed to complete the flow once the
// authorization server redirects back to the callback.
type session struct {
	clientID     string
	codeVerifier string
	nonce        string
	createdAt    time.Time
}

// server hosts the step-by-step UI.
type server struct {
	cfg      config
	tmpl     *template.Template
	mu       sync.Mutex
	sessions map[string]*session // keyed by state
}

func newServer(cfg config) *server {
	return &server{
		cfg: cfg,
		tmpl: template.Must(template.New("ui").
			Funcs(template.FuncMap{
				"add":    func(a, b int) int { return a + b },
				"pretty": prettyBody,
			}).
			Parse(uiTemplate)),
		sessions: make(map[string]*session),
	}
}

func startServer(addr string, cfg config) error {
	s := newServer(cfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleHome)
	mux.HandleFunc("/authorize", s.handleAuthorize)
	mux.HandleFunc("/callback", s.handleCallback)

	log.Printf("VCI authorization UI listening on http://localhost%s", normalizeAddr(addr))
	log.Printf("redirect_uri (callback): %s", cfg.redirectURI)
	return http.ListenAndServe(addr, mux)
}

// pageData is the view model for the UI template.
type pageData struct {
	Title     string
	Steps     []Step
	AuthURL   string
	Error     string
	Callback  *callbackView
	Choices   *choicesView
	Exchanges []HTTPExchange
}

type choicesView struct {
	CredentialIssuer   string
	CredentialEndpoint string
	Servers            []string
	Credentials        []credentialChoice
}

type credentialChoice struct {
	ID     string
	Format string
}

type callbackView struct {
	Code         string
	State        string
	Error        string
	ErrorDesc    string
	Matched      bool
	CodeVerifier string
	Nonce        string
}

// handleHome lists the credential issuer's authorization servers to choose from.
func (s *server) handleHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var issuer IssuerMetadata
	client := newLoggingClient(nil, newHTTPLog())
	if err := fetchJSON(ctx, client, s.cfg.issuerMetadataURL, &issuer); err != nil {
		s.render(w, pageData{Title: "Choose an authorization server", Error: err.Error()})
		return
	}

	choices := &choicesView{
		CredentialIssuer:   issuer.CredentialIssuer,
		CredentialEndpoint: issuer.CredentialEndpoint,
		Servers:            issuer.AuthorizationServers,
	}
	for id := range issuer.CredentialConfigurationsSupported {
		choices.Credentials = append(choices.Credentials, credentialChoice{
			ID:     id,
			Format: issuer.CredentialConfigurationsSupported[id].Format,
		})
	}
	sort.Slice(choices.Credentials, func(i, j int) bool {
		return choices.Credentials[i].ID < choices.Credentials[j].ID
	})

	data := pageData{Title: "Choose a credential and authorization server", Choices: choices}
	if len(choices.Servers) == 0 {
		data.Error = "issuer metadata lists no authorization_servers"
	}
	s.render(w, data)
}

// handleAuthorize runs the flow against the credential and authorization server
// chosen on the home page.
func (s *server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	chosenAS := q.Get("as")

	cfg := s.cfg
	if cred := q.Get("credential"); cred != "" {
		cfg.credConfigID = cred
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	res, err := buildAuthorization(ctx, cfg, chosenAS)
	if res.State != "" {
		s.mu.Lock()
		s.sessions[res.State] = &session{
			clientID:     res.ClientID,
			codeVerifier: res.CodeVerifier,
			nonce:        res.Nonce,
			createdAt:    time.Now(),
		}
		s.mu.Unlock()
	}

	data := pageData{
		Title:     "Authorization flow",
		Steps:     res.Steps,
		AuthURL:   res.AuthURL,
		Exchanges: res.Exchanges,
	}
	if err != nil {
		data.Error = err.Error()
	}
	s.render(w, data)
}

func (s *server) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")

	cb := &callbackView{
		Code:      q.Get("code"),
		State:     state,
		Error:     q.Get("error"),
		ErrorDesc: q.Get("error_description"),
	}
	s.mu.Lock()
	if sess, ok := s.sessions[state]; ok {
		cb.Matched = true
		cb.CodeVerifier = sess.codeVerifier
		cb.Nonce = sess.nonce
	}
	s.mu.Unlock()

	s.render(w, pageData{Title: "Authorization callback", Callback: cb})
}

func (s *server) render(w http.ResponseWriter, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}

func normalizeAddr(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return addr
	}
	return ":" + addr
}

const uiTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · VCI</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin: 0; padding: 2rem;
         background: #0f1117; color: #e6e6e6; line-height: 1.5; }
  h1 { font-size: 1.25rem; margin: 0 0 1.5rem; }
  .step { border: 1px solid #2a2f3a; border-radius: 8px; margin-bottom: 1rem; overflow: hidden; }
  .step-head { display: flex; align-items: center; gap: .6rem; padding: .7rem 1rem;
               background: #161a23; font-weight: 600; }
  summary { list-style: none; cursor: pointer; }
  summary::-webkit-details-marker { display: none; }
  .step-head::before { content: "\25B8"; color: #8aa0c0; font-size: .8rem; }
  details[open] > .step-head::before { content: "\25BE"; }
  .badge { font-size: .7rem; padding: .15rem .5rem; border-radius: 999px; font-weight: 700; }
  .ok { background: #143d2b; color: #4ade80; }
  .error { background: #4a1d22; color: #f87171; }
  dl { margin: 0; padding: .5rem 1rem 1rem; display: grid; grid-template-columns: max-content 1fr; gap: .25rem .9rem; }
  dt { color: #8aa0c0; white-space: nowrap; }
  dd { margin: 0; word-break: break-all; }
  .err-line { padding: .5rem 1rem; color: #f87171; }
  a.button { display: inline-block; margin: 1rem 0; padding: .7rem 1.2rem; border-radius: 8px;
             background: #2563eb; color: #fff; text-decoration: none; font-weight: 700; }
  a { color: #60a5fa; }
  .as-list { list-style: none; margin: 0; padding: 0; }
  .as-item { display: flex; justify-content: space-between; align-items: center; gap: 1rem;
             border: 1px solid #2a2f3a; border-radius: 8px; padding: .8rem 1rem; margin-bottom: .6rem;
             background: #161a23; }
  .as-item .url { word-break: break-all; }
  .as-item .pick { white-space: nowrap; padding: .45rem .9rem; border-radius: 6px;
                   background: #2563eb; color: #fff; text-decoration: none; font-weight: 700;
                   border: 0; cursor: pointer; font: inherit; }
  .muted { color: #8aa0c0; }
  .topbar { margin-bottom: 1.5rem; }
  select { font: inherit; padding: .5rem; border-radius: 6px; background: #161a23; color: #e6e6e6;
           border: 1px solid #2a2f3a; min-width: 22rem; }
  label { display: block; margin: .3rem 0; color: #8aa0c0; }
  pre { margin: 0; white-space: pre-wrap; word-break: break-all; background: #0b0d12;
        padding: .6rem .8rem; border-radius: 6px; font-size: .82rem; }
  h2 { font-size: 1rem; margin: 2rem 0 .8rem; }
  .banner { padding: .8rem 1rem; border-radius: 8px; margin-bottom: 1.5rem; }
  .banner.error { background: #4a1d22; color: #f87171; }
  .banner.ok { background: #143d2b; color: #4ade80; }
  code { word-break: break-all; }
</style>
</head>
<body>
<h1>{{.Title}}</h1>

{{if .Choices}}
  {{with .Choices}}
    <div class="topbar muted">
      Credential issuer: <code>{{.CredentialIssuer}}</code>
    </div>
    <form action="/authorize" method="get">
      <label for="credential">Credential ({{len .Credentials}} offered):</label>
      <select id="credential" name="credential">
        {{range .Credentials}}
          <option value="{{.ID}}">{{.ID}} — {{.Format}}</option>
        {{end}}
      </select>
      <p>Then pick an authorization server to run the flow against:</p>
      <ul class="as-list">
        {{range .Servers}}
          <li class="as-item">
            <span class="url"><code>{{.}}</code></span>
            <button class="pick" type="submit" name="as" value="{{.}}">Use this server &rarr;</button>
          </li>
        {{end}}
      </ul>
    </form>
  {{end}}
{{else if .Callback}}
  {{with .Callback}}
    {{if .Error}}
      <div class="banner error">Authorization error: {{.Error}} — {{.ErrorDesc}}</div>
    {{else}}
      <div class="banner ok">Authorization code received.</div>
    {{end}}
    <details class="step" open>
      <summary class="step-head">Callback parameters</summary>
      <dl>
        <dt>code</dt><dd><code>{{.Code}}</code></dd>
        <dt>state</dt><dd><code>{{.State}}</code></dd>
        <dt>state matched</dt><dd>{{.Matched}}</dd>
        {{if .Matched}}
        <dt>code_verifier</dt><dd><code>{{.CodeVerifier}}</code></dd>
        <dt>nonce</dt><dd><code>{{.Nonce}}</code></dd>
        {{end}}
      </dl>
    </details>
    <p>Next step: exchange this code at the mTLS token endpoint
       (<code>private_key_jwt</code> + PKCE <code>code_verifier</code>) for a
       certificate-bound access token.</p>
    <p><a href="/">&larr; Start a new authorization request</a></p>
  {{end}}
{{else}}
  <p class="topbar">
    <a href="/">&larr; Choose a different authorization server</a>
    &nbsp;·&nbsp;
    <a href="#" onclick="toggleAll(true);return false">Expand all</a>
    &nbsp;·&nbsp;
    <a href="#" onclick="toggleAll(false);return false">Collapse all</a>
  </p>
  {{if .Error}}
    <div class="banner error">Flow stopped: {{.Error}}</div>
  {{end}}

  {{range $i, $s := .Steps}}
    <details class="step" open>
      <summary class="step-head">
        <span class="badge {{$s.Status}}">{{$s.Status}}</span>
        {{add $i 1}}. {{$s.Title}}
      </summary>
      {{if $s.Error}}<div class="err-line">{{$s.Error}}</div>{{end}}
      {{if $s.Fields}}
      <dl>
        {{range $s.Fields}}<dt>{{.Key}}</dt><dd><code>{{.Value}}</code></dd>{{end}}
      </dl>
      {{end}}
    </details>
  {{end}}

  {{if .AuthURL}}
    <a class="button" href="{{.AuthURL}}">Continue to authorization server &rarr;</a>
  {{end}}

  {{if .Exchanges}}
    <h2>HTTP traffic ({{len .Exchanges}})</h2>
    {{range .Exchanges}}
      <details class="step">
        <summary class="step-head">
          <span class="badge {{if .Err}}error{{else}}ok{{end}}">{{if .Err}}ERR{{else}}{{.StatusCode}}{{end}}</span>
          {{.Method}} {{.URL}} <span class="muted">({{.DurationMS}}ms)</span>
        </summary>
        <dl>
          {{if .Err}}<dt>error</dt><dd>{{.Err}}</dd>{{end}}
          <dt>request</dt><dd><pre>{{pretty .ReqBody}}</pre></dd>
          <dt>response</dt><dd><pre>{{pretty .RespBody}}</pre></dd>
        </dl>
      </details>
    {{end}}
  {{end}}
{{end}}
<script>
function toggleAll(open) {
  document.querySelectorAll('details.step').forEach(function (d) { d.open = open; });
}
</script>
</body>
</html>`
