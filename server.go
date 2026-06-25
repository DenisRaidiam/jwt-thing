package main

import (
	"context"
	"fmt"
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
	clientID      string
	codeVerifier  string
	nonce         string
	tokenEndpoint string
	asIssuer      string
	credConfigID  string
	accessToken   string
	tokenType     string
	credentialID  string
	fullCheck     bool
	// Lucky-spin game state, carried to the verdict screen for the final share.
	luckyPlayed   bool
	luckyWon      bool   // wheel landed on the predicted credential
	predicted     string // the credential the user bet on
	validityGuess string // "valid" or "invalid": the second guess
	createdAt     time.Time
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
				"validCount": func(rows []fullCheckRow) int {
					n := 0
					for _, r := range rows {
						if r.Valid {
							n++
						}
					}
					return n
				},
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
	mux.HandleFunc("/token", s.handleToken)
	mux.HandleFunc("/credential", s.handleCredential)
	mux.HandleFunc("/fullcheck", s.handleFullCheck)

	log.Printf("VCI authorization UI listening on http://localhost%s", normalizeAddr(addr))
	log.Printf("redirect_uri (callback): %s", cfg.redirectURI)
	return http.ListenAndServe(addr, mux)
}

// pageData is the view model for the UI template.
type pageData struct {
	Title          string
	Credential     string
	Steps          []Step
	AuthURL        string
	Error          string
	Callback       *callbackView
	Choices        *choicesView
	Token          *tokenView
	Credentials    []credentialView
	Validation     *credentialValidation
	SDVerification *credentialValidation
	FullCheck      []fullCheckRow
	Exchanges      []HTTPExchange
	Lucky          *luckyResultView
}

// luckyResultView carries the lucky-spin game outcome to the verdict screen so
// the final share popup can report both guesses.
type luckyResultView struct {
	WheelWon        bool   // the wheel landed on the predicted credential
	Predicted       string // credential the user bet on
	Actual          string // credential actually selected
	ValidityGuess   string // "valid" or "invalid"
	ActualValid     bool   // whether the credential actually verified
	ValidityCorrect bool   // the validity guess matched the verdict
	ShareText       string // pre-built message for sharing both results
}

type credentialView struct {
	Raw         string
	Header      string
	Payload     string
	Disclosures []string
	KeyBinding  string
}

type tokenView struct {
	AccessToken           string
	TokenType             string
	ExpiresIn             int
	Scope                 string
	CNonce                string
	CredentialIdentifiers []string
	State                 string
	FullCheck             bool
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
	// The redirect_uri is the site root, so an authorization response comes back
	// here — render it as the callback rather than the home page. Cover query,
	// form_post (POST body), and JARM (a "response" JWT).
	r.ParseForm()
	if r.Form.Get("code") != "" || r.Form.Get("error") != "" || r.Form.Get("response") != "" {
		s.handleCallback(w, r)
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
	cfg.fullCheck = q.Get("fullcheck") == "1"

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	res, err := buildAuthorization(ctx, cfg, chosenAS)
	if res.State != "" {
		s.mu.Lock()
		s.sessions[res.State] = &session{
			clientID:      res.ClientID,
			codeVerifier:  res.CodeVerifier,
			nonce:         res.Nonce,
			tokenEndpoint: res.TokenEndpoint,
			asIssuer:      res.ASIssuer,
			credConfigID:  cfg.credConfigID,
			fullCheck:     cfg.fullCheck,
			luckyPlayed:   q.Get("lucky") == "1",
			luckyWon:      q.Get("lucky_won") == "1",
			predicted:     q.Get("predicted"),
			validityGuess: q.Get("validity_guess"),
			createdAt:     time.Now(),
		}
		s.mu.Unlock()
	}

	credential := cfg.credConfigID
	if cfg.fullCheck {
		credential = "all credentials"
	}
	data := pageData{
		Title:      "Authorization flow",
		Credential: credential,
		Steps:      res.Steps,
		AuthURL:    res.AuthURL,
		Exchanges:  res.Exchanges,
	}
	if err != nil {
		data.Error = err.Error()
	}
	s.render(w, data)
}

func (s *server) handleCallback(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	code := r.Form.Get("code")
	state := r.Form.Get("state")
	errCode := r.Form.Get("error")
	errDesc := r.Form.Get("error_description")

	// JARM: the authorization response is delivered as a "response" JWT whose
	// payload carries the parameters. We surface them without verifying the
	// signature (display/debug tool); encrypted JARM can't be read here.
	if resp := r.Form.Get("response"); resp != "" {
		if claims, err := decodeJWTClaims(resp); err == nil {
			if v, ok := claims["code"].(string); ok && code == "" {
				code = v
			}
			if v, ok := claims["state"].(string); ok && state == "" {
				state = v
			}
			if v, ok := claims["error"].(string); ok && errCode == "" {
				errCode = v
			}
			if v, ok := claims["error_description"].(string); ok && errDesc == "" {
				errDesc = v
			}
		} else {
			errCode = "unreadable_jarm_response"
			errDesc = "could not decode the JARM response JWT (it may be encrypted): " + err.Error()
		}
	}

	cb := &callbackView{
		Code:      code,
		State:     state,
		Error:     errCode,
		ErrorDesc: errDesc,
	}
	var credential string
	s.mu.Lock()
	if sess, ok := s.sessions[state]; ok {
		cb.Matched = true
		cb.CodeVerifier = sess.codeVerifier
		cb.Nonce = sess.nonce
		credential = credLabel(sess)
	}
	s.mu.Unlock()

	s.render(w, pageData{Title: "Authorization callback", Credential: credential, Callback: cb})
}

// handleToken exchanges the authorization code (matched to a stored session via
// state) for an access token at the mTLS token endpoint.
func (s *server) handleToken(w http.ResponseWriter, r *http.Request) {
	// POST only: authorization codes are single-use, and a GET link can be
	// prefetched by the browser or replayed on reload, consuming the code early.
	r.ParseForm()
	state := r.Form.Get("state")
	code := r.Form.Get("code")

	s.mu.Lock()
	sess, ok := s.sessions[state]
	s.mu.Unlock()
	if !ok {
		s.render(w, pageData{Title: "Token exchange", Error: "unknown or expired state; start a new authorization request"})
		return
	}

	cfg := s.cfg
	cfg.clientID = sess.clientID

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	res, err := exchangeCode(ctx, cfg, code, sess.codeVerifier, sess.tokenEndpoint, sess.asIssuer)
	data := pageData{
		Title:      "Token exchange",
		Credential: credLabel(sess),
		Steps:      res.Steps,
		Exchanges:  res.Exchanges,
	}
	if res.Token != nil {
		ids := res.Token.credentialIdentifiers()
		data.Token = &tokenView{
			AccessToken:           res.Token.AccessToken,
			TokenType:             res.Token.TokenType,
			ExpiresIn:             res.Token.ExpiresIn,
			Scope:                 res.Token.Scope,
			CNonce:                res.Token.CNonce,
			CredentialIdentifiers: ids,
			State:                 state,
			FullCheck:             sess.fullCheck,
		}
		// Remember the token so the credential step can use it.
		s.mu.Lock()
		sess.accessToken = res.Token.AccessToken
		sess.tokenType = res.Token.TokenType
		if len(ids) > 0 {
			sess.credentialID = ids[0]
		}
		s.mu.Unlock()
	}
	if err != nil {
		data.Error = err.Error()
	}
	s.render(w, data)
}

// handleCredential completes issuance: builds a holder JWT proof over a fresh
// c_nonce and POSTs it with the access token to the credential endpoint.
func (s *server) handleCredential(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	state := r.Form.Get("state")

	s.mu.Lock()
	sess, ok := s.sessions[state]
	s.mu.Unlock()
	if !ok || sess.accessToken == "" {
		s.render(w, pageData{
			Title:          "Credential request",
			Error:          "no access token for this session; run the token exchange first",
			SDVerification: notRunSDVerification("not reached — no access token; run the token exchange first"),
		})
		return
	}

	cfg := s.cfg
	cfg.clientID = sess.clientID
	if sess.credConfigID != "" {
		cfg.credConfigID = sess.credConfigID
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	res, err := requestCredential(ctx, cfg, sess.accessToken, sess.tokenType, sess.credentialID)
	data := pageData{
		Title:      "Credential request",
		Credential: credLabel(sess),
		Steps:      res.Steps,
		Exchanges:  res.Exchanges,
	}
	for _, raw := range res.Credentials {
		d := decodeSDJWT(raw)
		data.Credentials = append(data.Credentials, credentialView{
			Raw:         raw,
			Header:      d.Header,
			Payload:     d.Payload,
			Disclosures: d.Disclosures,
			KeyBinding:  d.KeyBinding,
		})
	}
	// The verdict: the validation result if we got a credential, otherwise a
	// failed verdict carrying the error.
	data.Validation = res.Validation
	data.SDVerification = res.SDVerification
	if data.Validation == nil {
		found, expected := "no credential issued", "A credential returned with HTTP 200"
		if err != nil {
			if code, desc := parseEndpointError(err.Error()); code != "" {
				found = code
				if desc != "" {
					expected = desc
				}
			}
		}
		data.Validation = &credentialValidation{
			Valid:  false,
			Checks: []credentialCheck{{Name: "Credential issued", OK: false, Detail: found, Expected: expected}},
		}
	}
	if err != nil {
		data.Error = err.Error()
	}
	if sess.luckyPlayed {
		data.Lucky = buildLuckyResult(sess, data.Validation.Valid)
	}
	s.render(w, data)
}

// buildLuckyResult compares both lucky-spin guesses against the outcome and
// builds the share message reporting both.
func buildLuckyResult(sess *session, actualValid bool) *luckyResultView {
	validityCorrect := (sess.validityGuess == "valid") == actualValid
	lv := &luckyResultView{
		WheelWon:        sess.luckyWon,
		Predicted:       sess.predicted,
		Actual:          sess.credConfigID,
		ValidityGuess:   sess.validityGuess,
		ActualValid:     actualValid,
		ValidityCorrect: validityCorrect,
	}

	wheel := "missed"
	if sess.luckyWon {
		wheel = "nailed it"
	}
	verdict := "INVALID"
	if actualValid {
		verdict = "VALID"
	}
	valGuess := "valid"
	if sess.validityGuess == "invalid" {
		valGuess = "invalid"
	}
	validityWord := "wrong"
	if validityCorrect {
		validityWord = "right"
	}
	lv.ShareText = fmt.Sprintf(
		"🎲 VCI credential wheel: I bet on %q, landed on %q — %s 🎯. Then I guessed it'd be %s and it was %s — %s ✅. #VerifiableCredentials #SDJWT",
		sess.predicted, sess.credConfigID, wheel, valGuess, verdict, validityWord)
	return lv
}

// handleFullCheck attempts issuance for every credential using the session's
// access token and renders a pass/fail table.
func (s *server) handleFullCheck(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	state := r.Form.Get("state")

	s.mu.Lock()
	sess, ok := s.sessions[state]
	s.mu.Unlock()
	if !ok || sess.accessToken == "" {
		s.render(w, pageData{Title: "Full credential check", Error: "no access token for this session; run the token exchange first"})
		return
	}

	cfg := s.cfg
	cfg.clientID = sess.clientID

	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()

	res, err := runFullCheck(ctx, cfg, sess.accessToken, sess.tokenType)
	data := pageData{
		Title:      "Full credential check",
		Credential: "all credentials",
		Steps:      res.Steps,
		FullCheck:  res.FullCheck,
		Exchanges:  res.Exchanges,
	}
	if err != nil {
		data.Error = err.Error()
	}
	s.render(w, data)
}

func (s *server) render(w http.ResponseWriter, data pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}

// credLabel describes the credential a session's flow is checking.
func credLabel(sess *session) string {
	if sess.fullCheck {
		return "all credentials"
	}
	return sess.credConfigID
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
  h1 { font-size: 1.25rem; margin: 0 0 .5rem; }
  .cred-banner { display: inline-block; margin: 0 0 1.5rem; padding: .4rem .9rem; border-radius: 999px;
                 background: #161a23; border: 1px solid #2a2f3a; color: #8aa0c0; font-size: .85rem; }
  .cred-banner code { color: #e6e6e6; }
  .step { border: 1px solid #2a2f3a; border-radius: 8px; margin-bottom: 1rem; overflow: hidden; }
  .step-head { display: flex; align-items: center; gap: .6rem; padding: .7rem 1rem;
               background: #161a23; font-weight: 600; }
  summary { list-style: none; cursor: pointer; }
  summary::-webkit-details-marker { display: none; }
  .step-head::before { content: "\25B8"; color: #8aa0c0; font-size: .8rem;
                       display: inline-block; transition: transform .2s ease; }
  details[open] > .step-head::before { transform: rotate(90deg); }
  .badge { font-size: .7rem; padding: .15rem .5rem; border-radius: 999px; font-weight: 700; }
  .ok { background: #143d2b; color: #4ade80; }
  .error { background: #4a1d22; color: #f87171; }
  dl { margin: 0; padding: .5rem 1rem 1rem; display: grid; grid-template-columns: max-content 1fr; gap: .25rem .9rem; }
  dt { color: #8aa0c0; white-space: nowrap; }
  dd { margin: 0; word-break: break-all; }
  .err-line { padding: .5rem 1rem; color: #f87171; }
  a.button, button.button { display: inline-block; margin: 1rem 0; padding: .7rem 1.2rem; border-radius: 8px;
             background: #2563eb; color: #fff; text-decoration: none; font-weight: 700;
             border: 0; cursor: pointer; font: inherit; }
  .next-step { position: fixed; top: 1.2rem; right: 1.2rem; z-index: 30; margin: 0; }
  .next-step .button, .next-step button.button { margin: 0; box-shadow: 0 4px 16px rgba(0,0,0,.5); }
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
  .hero { text-align: center; padding: 2.5rem 1rem; border-radius: 16px; margin-bottom: 1.5rem;
          box-shadow: 0 10px 40px rgba(0,0,0,.4); }
  .hero.valid { background: radial-gradient(circle at 50% 0%, #16a34a 0%, #0b3d1f 70%);
                border: 2px solid #22c55e; }
  .hero.invalid { background: radial-gradient(circle at 50% 0%, #b91c1c 0%, #3d0b0b 70%);
                  border: 2px solid #ef4444; }
  .hero-emoji { font-size: 4rem; line-height: 1.1; animation: pop .6s ease-out; }
  .hero.valid .hero-emoji { animation: pop .6s ease-out, float 2.5s ease-in-out infinite .6s; }
  .hero-title { font-size: 2rem; font-weight: 900; letter-spacing: .06em; margin-top: .5rem; }
  .hero.valid .hero-title { color: #bbf7d0; text-shadow: 0 0 18px rgba(34,197,94,.6); }
  .hero.invalid .hero-title { color: #fecaca; text-shadow: 0 0 18px rgba(239,68,68,.5); }
  .hero-sub { margin-top: .5rem; color: #f1f5f9; opacity: .9; }
  @keyframes pop { 0% { transform: scale(.5); opacity: 0; } 60% { transform: scale(1.18); } 100% { transform: scale(1); opacity: 1; } }
  @keyframes float { 0%,100% { transform: translateY(0); } 50% { transform: translateY(-10px); } }
  .checks { margin-bottom: 1.5rem; }
  .check { display: flex; gap: .6rem; align-items: baseline; padding: .45rem .8rem;
           border-radius: 6px; margin-bottom: .35rem; }
  .check.pass { background: #0e2a1a; }
  .check.fail { background: #2c1113; }
  .check-mark { font-weight: 900; font-size: 1.05rem; }
  .check.pass .check-mark { color: #4ade80; }
  .check.fail .check-mark { color: #f87171; }
  .check-name { font-weight: 700; }
  .check-detail { color: #8aa0c0; word-break: break-all; }
  .wheel-pointer { position: absolute; top: -4px; left: 50%; transform: translateX(-50%);
                   width: 0; height: 0; border-left: 13px solid transparent;
                   border-right: 13px solid transparent; border-top: 22px solid #e6e6e6; z-index: 2; }
  #wheel { border-radius: 50%; box-shadow: 0 6px 24px rgba(0,0,0,.5); }
  .modal-overlay { position: fixed; inset: 0; background: rgba(0,0,0,.65); z-index: 50;
                   display: flex; align-items: flex-start; justify-content: center;
                   padding-top: 4vh; overflow-y: auto; }
  .modal-box { background: #161a23; border: 1px solid #2a2f3a; border-radius: 12px;
               padding: 1.5rem 1.8rem; max-width: 480px; width: 90%; text-align: center;
               box-shadow: 0 12px 48px rgba(0,0,0,.6); }
  .modal-title { margin: 0 0 .6rem; font-size: 1.4rem; }
  .modal-box.won { border-color: #16a34a; }
  .modal-box.lost { border-color: #dc2626; }
  .modal-actions { margin-top: 1.2rem; display: flex; gap: .6rem; justify-content: center; }
  .vtable { width: 100%; border-collapse: collapse; margin-bottom: 1.5rem; font-size: .82rem; }
  .vtable th, .vtable td { text-align: left; padding: .5rem .7rem; border-bottom: 1px solid #2a2f3a;
                           vertical-align: top; word-break: break-word; }
  .vtable th { color: #8aa0c0; font-weight: 700; }
  .vtable tr.fail td { background: #2c1113; }
  .vtable td.res { white-space: nowrap; font-weight: 700; }
  .vtable tr.pass td.res { color: #4ade80; }
  .vtable tr.fail td.res { color: #f87171; }

  /* ---- transitions & animations ---- */
  body { animation: pageIn .5s ease both; }
  @keyframes pageIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
  @keyframes rise { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: none; } }
  @keyframes slideDown { from { opacity: 0; transform: translateY(-6px); } to { opacity: 1; transform: none; } }
  @keyframes fadeIn { from { opacity: 0; } to { opacity: 1; } }
  @keyframes popIn { from { opacity: 0; transform: scale(.85) translateY(12px); } to { opacity: 1; transform: none; } }
  @keyframes nudge { 0%,100% { transform: translateY(0); } 50% { transform: translateY(-3px); } }

  a { transition: color .15s ease; }
  a:hover { color: #93c5fd; }

  /* buttons lift on hover, press on click */
  a.button, button.button, .pick { transition: transform .12s ease, box-shadow .2s ease, filter .2s ease, background-color .2s ease; }
  a.button:hover, button.button:hover, .pick:hover { transform: translateY(-2px); box-shadow: 0 6px 18px rgba(37,99,235,.45); filter: brightness(1.08); }
  a.button:active, button.button:active, .pick:active { transform: translateY(0) scale(.97); }
  .next-step .button, .next-step button.button { animation: nudge 2.4s ease-in-out infinite; }
  .next-step .button:hover { animation: none; }

  /* cards fade up, with a short stagger, and lift on hover */
  .step { animation: rise .45s ease both; transition: border-color .2s ease, box-shadow .25s ease, transform .15s ease; }
  .step:hover { border-color: #3b465b; box-shadow: 0 6px 22px rgba(0,0,0,.35); }
  .step:nth-of-type(1){animation-delay:.02s}.step:nth-of-type(2){animation-delay:.06s}
  .step:nth-of-type(3){animation-delay:.10s}.step:nth-of-type(4){animation-delay:.14s}
  .step:nth-of-type(5){animation-delay:.18s}.step:nth-of-type(6){animation-delay:.22s}
  .step:nth-of-type(7){animation-delay:.26s}.step:nth-of-type(8){animation-delay:.30s}
  details[open] > dl, details[open] > .err-line { animation: slideDown .25s ease both; }

  /* lists, banners, verdicts ease in */
  .banner, .cred-banner, .hero, .vtable, .checks { animation: rise .45s ease both; }
  .check { animation: rise .4s ease both; }
  .as-item { transition: transform .15s ease, border-color .2s ease, box-shadow .2s ease, background-color .2s ease; }
  .as-item:hover { transform: translateX(5px); border-color: #3b465b; background: #1b2130; box-shadow: 0 4px 16px rgba(0,0,0,.3); }
  .badge { transition: transform .15s ease; }

  /* table row hover */
  .vtable tbody tr { transition: background-color .15s ease; }
  .vtable tbody tr:hover td { background: #1b2130; }

  /* modal: overlay fades, box pops in */
  .modal-overlay { animation: fadeIn .2s ease both; }
  .modal-box { animation: popIn .3s cubic-bezier(.2,.8,.2,1.2) both; }
  .modal-box.won { animation: popIn .3s cubic-bezier(.2,.8,.2,1.2) both, float 2.2s ease-in-out infinite .3s; }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
  }
</style>
</head>
<body>
<h1>{{.Title}}</h1>
{{if .Credential}}<div class="cred-banner">Checking credential: <code>{{.Credential}}</code></div>{{end}}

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
      <div style="margin:.8rem 0; display:flex; gap:.6rem; flex-wrap:wrap; align-items:center;">
        <button class="pick" type="button" id="luckyBtn" onclick="imFeelingLucky()">&#127922; I'm Feeling Lucky</button>
        <button class="pick" type="button" onclick="runFullCheck()">&#128269; Full check — try all credentials</button>
        <span class="muted">spin for a random credential, or test every credential at once</span>
      </div>
      <div id="wheelWrap" style="display:none; text-align:center; margin:1rem 0;">
        <div style="position:relative; display:inline-block;">
          <div class="wheel-pointer"></div>
          <canvas id="wheel" width="320" height="320"></canvas>
        </div>
        <p id="wheelStatus" class="muted">Spinning the wheel of credentials&hellip;</p>
      </div>

      <!-- Lucky-spin prediction + win/lose popup -->
      <div id="luckyModal" class="modal-overlay" style="display:none;">
        <div class="modal-box">
          <div id="predictPhase">
            <h3 class="modal-title">&#127922; Place your bet</h3>
            <p class="muted">Predict which credential the wheel will land on, then spin.</p>
            <select id="predictPick"></select>
            <div class="modal-actions">
              <button class="pick" type="button" onclick="cancelLucky()">Cancel</button>
              <button class="pick" type="button" id="spinBtn" onclick="confirmPrediction()">Spin the wheel &#127919;</button>
            </div>
          </div>
          <div id="resultPhase" style="display:none;">
            <h3 class="modal-title" id="resultTitle"></h3>
            <p id="resultBody"></p>
            <p class="muted">Second guess: will this credential pass verification?</p>
            <div class="modal-actions">
              <button class="pick" type="button" onclick="proceedLucky('valid')">&#9989; It'll be valid</button>
              <button class="pick" type="button" onclick="proceedLucky('invalid')">&#10060; It'll be invalid</button>
            </div>
          </div>
        </div>
      </div>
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
    {{if and .Code .Matched}}
      <form class="next-step" action="/token" method="post">
        <input type="hidden" name="state" value="{{.State}}">
        <input type="hidden" name="code" value="{{.Code}}">
        <button class="button" type="submit">Exchange code for token &rarr;</button>
      </form>
    {{end}}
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
  {{if .Validation}}
    {{if .Validation.Valid}}
      <div class="hero valid">
        <div class="hero-emoji">🎉&nbsp;✅&nbsp;🥳</div>
        <div class="hero-title">CREDENTIAL VALID</div>
        <div class="hero-sub">Issued, well-formed, unexpired, and cryptographically bound to your proof key.</div>
      </div>
      <div class="checks">
        {{range .Validation.Checks}}
          <div class="check {{if .OK}}pass{{else}}fail{{end}}">
            <span class="check-mark">{{if .OK}}&#10003;{{else}}&#10007;{{end}}</span>
            <span class="check-name">{{.Name}}</span>
            {{if .Detail}}<span class="check-detail">{{.Detail}}</span>{{end}}
          </div>
        {{end}}
      </div>
    {{else}}
      <div class="hero invalid">
        <div class="hero-emoji">❌&nbsp;😢&nbsp;💔</div>
        <div class="hero-title">CREDENTIAL INVALID</div>
        <div class="hero-sub">Here is exactly what failed and what a valid credential should look like.</div>
      </div>
      <table class="vtable">
        <thead>
          <tr><th>Check</th><th>Result</th><th>What we found</th><th>What a valid credential has</th></tr>
        </thead>
        <tbody>
          {{range .Validation.Checks}}
            <tr class="{{if .OK}}pass{{else}}fail{{end}}">
              <td>{{.Name}}</td>
              <td class="res">{{if .OK}}&#10003; pass{{else}}&#10007; fail{{end}}</td>
              <td><code>{{.Detail}}</code></td>
              <td>{{.Expected}}</td>
            </tr>
          {{end}}
        </tbody>
      </table>
    {{end}}
  {{end}}

  {{if .SDVerification}}
    <h2>SD-JWT presentation verification (§7.1 / §7.3)
      {{if .SDVerification.Valid}}<span class="badge ok">VALID</span>{{else}}<span class="badge error">INVALID</span>{{end}}
    </h2>
    <p class="muted">Every step of the SD-JWT and Key Binding verification procedure, with the value found and what a valid presentation requires.</p>
    <table class="vtable">
      <thead>
        <tr><th>Verification step</th><th>Result</th><th>Actual value</th><th>Expected</th></tr>
      </thead>
      <tbody>
        {{range .SDVerification.Checks}}
          <tr class="{{if .OK}}pass{{else}}fail{{end}}">
            <td>{{.Name}}</td>
            <td class="res">{{if .OK}}&#10003; pass{{else}}&#10007; fail{{end}}</td>
            <td><code>{{.Detail}}</code></td>
            <td>{{.Expected}}</td>
          </tr>
        {{end}}
      </tbody>
    </table>
  {{end}}

  {{if .Lucky}}
    {{with .Lucky}}
      <span id="luckyShareText" style="display:none;">{{.ShareText}}</span>
      <div id="shareModal" class="modal-overlay">
        <div class="modal-box {{if and .WheelWon .ValidityCorrect}}won{{else}}lost{{end}}">
          <h3 class="modal-title">🏁 Your lucky run</h3>
          <table class="vtable" style="margin:0 0 1rem;">
            <tbody>
              <tr class="{{if .WheelWon}}pass{{else}}fail{{end}}">
                <td>Wheel prediction</td>
                <td class="res">{{if .WheelWon}}&#10003; won{{else}}&#10007; missed{{end}}</td>
                <td>bet <code>{{.Predicted}}</code>, landed on <code>{{.Actual}}</code></td>
              </tr>
              <tr class="{{if .ValidityCorrect}}pass{{else}}fail{{end}}">
                <td>Validity guess</td>
                <td class="res">{{if .ValidityCorrect}}&#10003; right{{else}}&#10007; wrong{{end}}</td>
                <td>guessed <code>{{.ValidityGuess}}</code>, verdict <code>{{if .ActualValid}}valid{{else}}invalid{{end}}</code></td>
              </tr>
            </tbody>
          </table>
          <div class="modal-actions">
            <button class="pick" type="button" onclick="shareLucky()">&#128226; Share results</button>
            <button class="pick" type="button" onclick="closeShare()">Close</button>
          </div>
          <p id="shareNote" class="muted" style="display:none; margin-top:.6rem;"></p>
        </div>
      </div>
    {{end}}
  {{end}}

  {{if .FullCheck}}
    {{$valid := validCount .FullCheck}}
    <div class="hero {{if eq $valid (len .FullCheck)}}valid{{else}}invalid{{end}}">
      <div class="hero-emoji">&#128269;</div>
      <div class="hero-title">{{$valid}} / {{len .FullCheck}} VALID</div>
      <div class="hero-sub">Full credential check — issuance attempted for every credential.</div>
    </div>
    <table class="vtable">
      <thead><tr><th>Credential</th><th>Result</th><th>Reason</th></tr></thead>
      <tbody>
        {{range .FullCheck}}
          <tr class="{{if .Valid}}pass{{else}}fail{{end}}">
            <td>{{.CredentialID}}</td>
            <td class="res">{{if .Valid}}&#10003; valid{{else}}&#10007; invalid{{end}}</td>
            <td><code>{{.Reason}}</code></td>
          </tr>
        {{end}}
      </tbody>
    </table>
  {{end}}

  {{if .Error}}
    <div class="banner error">Flow stopped: {{.Error}}</div>
  {{end}}

  {{if .Token}}
    {{with .Token}}
      <div class="banner ok">Access token received.</div>
      <details class="step" open>
        <summary class="step-head">Token response</summary>
        <dl>
          <dt>access_token</dt><dd><pre>{{.AccessToken}}</pre></dd>
          <dt>token_type</dt><dd><code>{{.TokenType}}</code></dd>
          <dt>expires_in</dt><dd><code>{{.ExpiresIn}}s</code></dd>
          <dt>scope</dt><dd><code>{{.Scope}}</code></dd>
          {{if .CNonce}}<dt>c_nonce</dt><dd><code>{{.CNonce}}</code></dd>{{end}}
          {{if .CredentialIdentifiers}}
            <dt>credential_identifiers</dt>
            <dd>{{range .CredentialIdentifiers}}<code>{{.}}</code><br>{{end}}</dd>
          {{end}}
        </dl>
      </details>
      {{if .State}}
        {{if .FullCheck}}
          <form class="next-step" action="/fullcheck" method="post">
            <input type="hidden" name="state" value="{{.State}}">
            <button class="button" type="submit">Run full check &rarr;</button>
          </form>
        {{else}}
          <form class="next-step" action="/credential" method="post">
            <input type="hidden" name="state" value="{{.State}}">
            <button class="button" type="submit">Get credential &rarr;</button>
          </form>
        {{end}}
      {{end}}
    {{end}}
  {{end}}

  {{if .Credentials}}
    {{range $i, $c := .Credentials}}
      <details class="step" open>
        <summary class="step-head">Credential {{add $i 1}} (SD-JWT VC)</summary>
        <dl>
          <dt>raw</dt><dd><pre>{{$c.Raw}}</pre></dd>
          {{if $c.Header}}<dt>issuer JWT header</dt><dd><pre>{{$c.Header}}</pre></dd>{{end}}
          {{if $c.Payload}}<dt>issuer JWT payload</dt><dd><pre>{{$c.Payload}}</pre></dd>{{end}}
          {{if $c.Disclosures}}<dt>disclosures</dt><dd>{{range $c.Disclosures}}<pre>{{.}}</pre>{{end}}</dd>{{end}}
          {{if $c.KeyBinding}}<dt>key-binding JWT</dt><dd><pre>{{$c.KeyBinding}}</pre></dd>{{end}}
        </dl>
      </details>
    {{end}}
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
    <div class="next-step"><a class="button" href="{{.AuthURL}}">Continue to authorization server &rarr;</a></div>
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
function runFullCheck() {
  var sel = document.getElementById('credential');
  if (!sel) return;
  var form = sel.form;
  var servers = document.querySelectorAll('button.pick[name="as"]');
  if (!servers.length) return;
  var fc = document.createElement('input');
  fc.type = 'hidden'; fc.name = 'fullcheck'; fc.value = '1'; form.appendChild(fc);
  var h = document.createElement('input');
  h.type = 'hidden'; h.name = 'as'; h.value = servers[0].value; form.appendChild(h);
  form.submit();
}
var luckyTarget = -1; // credential index the wheel will land on, set per round
function imFeelingLucky() {
  var sel = document.getElementById('credential');
  if (!sel || !sel.options.length) return;
  var opts = Array.prototype.map.call(sel.options, function (o) { return o.value; });
  // Populate the prediction picker and open the modal.
  var pick = document.getElementById('predictPick');
  pick.innerHTML = '';
  opts.forEach(function (o) {
    var el = document.createElement('option');
    el.value = o; el.textContent = o; pick.appendChild(el);
  });
  showPredictPhase();
  document.getElementById('luckyModal').style.display = 'flex';
}
function showPredictPhase() {
  document.getElementById('predictPhase').style.display = 'block';
  document.getElementById('resultPhase').style.display = 'none';
  document.querySelector('#luckyModal .modal-box').className = 'modal-box';
}
function cancelLucky() {
  document.getElementById('luckyModal').style.display = 'none';
}
function confirmPrediction() {
  var sel = document.getElementById('credential');
  var opts = Array.prototype.map.call(sel.options, function (o) { return o.value; });
  var predicted = document.getElementById('predictPick').value;
  document.getElementById('luckyModal').style.display = 'none';
  var btn = document.getElementById('luckyBtn');
  if (btn) btn.disabled = true;
  luckyTarget = Math.floor(Math.random() * opts.length);
  spinWheel(opts, luckyTarget, function () {
    var actual = opts[luckyTarget];
    sel.value = actual;
    var status = document.getElementById('wheelStatus');
    if (status) status.textContent = 'Landed on: ' + actual;
    showLuckyResult(predicted === actual, predicted, actual);
  });
}
var luckyWon = false, luckyPredicted = '', luckyActual = '';
function showLuckyResult(won, predicted, actual) {
  luckyWon = won; luckyPredicted = predicted; luckyActual = actual;
  var box = document.querySelector('#luckyModal .modal-box');
  box.className = 'modal-box ' + (won ? 'won' : 'lost');
  document.getElementById('resultTitle').innerHTML = won
    ? '🎉 You won!'
    : '😢 Not this time';
  document.getElementById('resultBody').innerHTML = won
    ? 'You predicted <b>' + predicted + '</b> and the wheel landed on <b>' + actual + '</b>.'
    : 'You predicted <b>' + predicted + '</b> but the wheel landed on <b>' + actual + '</b>.';
  document.getElementById('predictPhase').style.display = 'none';
  document.getElementById('resultPhase').style.display = 'block';
  document.getElementById('luckyModal').style.display = 'flex';
}
// proceedLucky records the second guess (validity) and launches the flow,
// carrying both guesses to the verdict screen via the query string.
function proceedLucky(validityGuess) {
  document.getElementById('luckyModal').style.display = 'none';
  var sel = document.getElementById('credential');
  var form = sel.form;
  function hidden(name, value) {
    var h = document.createElement('input');
    h.type = 'hidden'; h.name = name; h.value = value; form.appendChild(h);
  }
  hidden('lucky', '1');
  hidden('lucky_won', luckyWon ? '1' : '0');
  hidden('predicted', luckyPredicted);
  hidden('validity_guess', validityGuess);
  var servers = document.querySelectorAll('button.pick[name="as"]');
  if (servers.length) {
    hidden('as', servers[Math.floor(Math.random() * servers.length)].value);
    form.submit();
  } else {
    var btn = document.getElementById('luckyBtn');
    if (btn) btn.disabled = false;
  }
}
// doShare offers the native share sheet, falling back to social intents and
// copy-to-clipboard rendered into noteEl.
function doShare(text, noteEl) {
  var url = window.location.origin;
  if (navigator.share) {
    navigator.share({ title: 'VCI Credential Wheel', text: text, url: url }).catch(function () {});
    return;
  }
  var enc = encodeURIComponent(text), eu = encodeURIComponent(url);
  var targets = [
    ['X / Twitter', 'https://twitter.com/intent/tweet?text=' + enc + '&url=' + eu],
    ['LinkedIn', 'https://www.linkedin.com/sharing/share-offsite/?url=' + eu],
    ['Facebook', 'https://www.facebook.com/sharer/sharer.php?u=' + eu + '&quote=' + enc],
    ['WhatsApp', 'https://api.whatsapp.com/send?text=' + enc + '%20' + eu]
  ];
  noteEl.innerHTML = 'Share to: ';
  targets.forEach(function (t, i) {
    var a = document.createElement('a');
    a.href = t[1]; a.target = '_blank'; a.rel = 'noopener'; a.textContent = t[0];
    noteEl.appendChild(a);
    if (i < targets.length - 1) noteEl.appendChild(document.createTextNode(' · '));
  });
  if (navigator.clipboard) {
    navigator.clipboard.writeText(text + ' ' + url).then(function () {
      noteEl.appendChild(document.createTextNode('  (copied to clipboard)'));
    }).catch(function () {});
  }
  noteEl.style.display = 'block';
}
function shareLucky() {
  var el = document.getElementById('luckyShareText');
  doShare(el ? el.textContent : '', document.getElementById('shareNote'));
}
function closeShare() { document.getElementById('shareModal').style.display = 'none'; }
function spinWheel(opts, target, done) {
  var wrap = document.getElementById('wheelWrap');
  if (wrap) wrap.style.display = 'block';
  var canvas = document.getElementById('wheel');
  var ctx = canvas.getContext('2d');
  var n = opts.length, size = canvas.width, cx = size / 2, cy = size / 2, r = size / 2 - 4;
  var seg = 2 * Math.PI / n;
  var colors = ['#16a34a', '#2563eb', '#b45309', '#9333ea', '#dc2626', '#0891b2', '#ca8a04', '#db2777'];
  function draw(rot) {
    ctx.clearRect(0, 0, size, size);
    for (var i = 0; i < n; i++) {
      var a0 = rot + i * seg, a1 = a0 + seg;
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, r, a0, a1); ctx.closePath();
      ctx.fillStyle = colors[i % colors.length]; ctx.fill();
      ctx.strokeStyle = 'rgba(0,0,0,.25)'; ctx.stroke();
      ctx.save(); ctx.translate(cx, cy); ctx.rotate(a0 + seg / 2);
      ctx.textAlign = 'right'; ctx.fillStyle = '#fff'; ctx.font = '10px ui-monospace, monospace';
      var label = opts[i]; if (label.length > 16) label = label.slice(0, 16);
      ctx.fillText(label, r - 8, 3); ctx.restore();
    }
    ctx.beginPath(); ctx.arc(cx, cy, 18, 0, 2 * Math.PI); ctx.fillStyle = '#0f1117'; ctx.fill();
    ctx.strokeStyle = '#e6e6e6'; ctx.stroke();
  }
  var spins = 6, finalRot = -Math.PI / 2 - (target * seg + seg / 2) + 2 * Math.PI * spins;
  var dur = 4200, t0 = null;
  function ease(t) { return 1 - Math.pow(1 - t, 3); }
  function frame(ts) {
    if (!t0) t0 = ts;
    var p = Math.min((ts - t0) / dur, 1);
    draw(finalRot * ease(p));
    if (p < 1) requestAnimationFrame(frame); else done();
  }
  requestAnimationFrame(frame);
}
</script>
</body>
</html>`
