package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	testAud   = "https://verifier.example"
	testNonce = "nonce-abc-123"
	testIss   = "https://issuer.example"
)

func ecKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func disclosure(t *testing.T, elems ...any) (raw, digest string) {
	t.Helper()
	b, err := json.Marshal(elems)
	if err != nil {
		t.Fatal(err)
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	digest, err = sdDigest("sha-256", raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, digest
}

// buildCredential signs an issuer SD-JWT bound to holderKey, with a top-level
// selectively-disclosed "given_name", a nested "address.region", an array
// element in "nationalities", and one undisclosed digest. Returns the bare
// SD-JWT and the disclosure strings.
func buildCredential(t *testing.T, issuerKey, holderKey crypto.Signer) (string, []string) {
	t.Helper()
	holderJWK, err := publicJWK(holderKey)
	if err != nil {
		t.Fatal(err)
	}

	dGiven, digGiven := disclosure(t, "salt1", "given_name", "Alice")
	dRegion, digRegion := disclosure(t, "salt2", "region", "Bavaria")
	dNat, digNat := disclosure(t, "salt3", "DE")
	_, digUndisclosed := disclosure(t, "salt4", "secret", "hidden") // never presented

	payload := map[string]any{
		"iss": testIss,
		"vct": "https://creds.example/demo",
		"exp": float64(time.Now().Add(time.Hour).Unix()),
		"cnf": map[string]any{"jwk": holderJWK},
		"_sd": []any{digGiven, digUndisclosed},
		"address": map[string]any{
			"country": "DE",
			"_sd":     []any{digRegion},
		},
		"nationalities": []any{
			map[string]any{"...": digNat},
			"US",
		},
		"_sd_alg": "sha-256",
	}

	header := map[string]any{"typ": "dc+sd-jwt", "alg": "ES256", "kid": "issuer-1"}
	issuerJWT, err := encodeJWT(issuerKey, "ES256", header, payload)
	if err != nil {
		t.Fatal(err)
	}
	disclosures := []string{dGiven, dRegion, dNat}
	sdjwt := issuerJWT + "~" + strings.Join(disclosures, "~") + "~"
	return sdjwt, disclosures
}

func defaultOpts(issuerKey crypto.Signer) sdVerifyOptions {
	return sdVerifyOptions{
		IssuerKey:         issuerKey.Public(),
		RequireKeyBinding: true,
		ExpectedAudience:  testAud,
		ExpectedNonce:     testNonce,
		IatLeeway:         5 * time.Minute,
	}
}

func checkByName(v sdVerification, name string) (credentialCheck, bool) {
	for _, c := range v.Checks {
		if c.Name == name {
			return c, true
		}
	}
	return credentialCheck{}, false
}

func mustCheck(t *testing.T, v sdVerification, name string, wantOK bool) {
	t.Helper()
	c, ok := checkByName(v, name)
	if !ok {
		t.Fatalf("no check named %q; checks: %s", name, checkNames(v))
	}
	if c.OK != wantOK {
		t.Errorf("check %q OK=%v, want %v (detail: %s)", name, c.OK, wantOK, c.Detail)
	}
}

func checkNames(v sdVerification) string {
	var n []string
	for _, c := range v.Checks {
		n = append(n, c.Name)
	}
	return strings.Join(n, ", ")
}

// TestVerifyValidPresentation is the happy path: a fully valid SD-JWT+KB passes
// every §7.1 and §7.3 check and reconstructs the disclosed payload.
func TestVerifyValidPresentation(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)
	pres, err := buildPresentation(sdjwt, holderKey, "ES256", testAud, testNonce)
	if err != nil {
		t.Fatal(err)
	}

	v := verifySDJWT(pres, defaultOpts(issuerKey))
	if !v.Valid {
		t.Fatalf("expected valid, checks:\n%s", dumpChecks(v))
	}
	for _, name := range []string{
		"Issuer signature valid", "Issuer signing alg is secure", "Disclosures verify against digests",
		"KB-JWT typ is kb+jwt", "KB-JWT signature valid", "KB-JWT iat within window",
		"KB-JWT aud matches verifier", "KB-JWT nonce matches", "KB-JWT sd_hash matches",
		"Holder key present in cnf",
	} {
		mustCheck(t, v, name, true)
	}

	// §7.1 payload reconstruction: disclosed claims present, undisclosed omitted.
	if v.Payload["given_name"] != "Alice" {
		t.Errorf("given_name not disclosed: %v", v.Payload["given_name"])
	}
	if _, ok := v.Payload["secret"]; ok {
		t.Errorf("undisclosed claim leaked into payload")
	}
	addr, _ := v.Payload["address"].(map[string]any)
	if addr["region"] != "Bavaria" || addr["country"] != "DE" {
		t.Errorf("nested disclosure wrong: %v", addr)
	}
	if _, leaked := v.Payload["_sd"]; leaked {
		t.Errorf("_sd should be stripped from processed payload")
	}
	nats, _ := v.Payload["nationalities"].([]any)
	if len(nats) != 2 {
		t.Errorf("nationalities = %v, want [DE US]", nats)
	}
}

func TestVerifyTamperedIssuerSignature(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)
	pres, _ := buildPresentation(sdjwt, holderKey, "ES256", testAud, testNonce)

	// Flip a character in the issuer JWT signature segment.
	i := strings.IndexByte(pres, '~')
	seg := strings.Split(pres[:i], ".")
	seg[2] = mangle(seg[2])
	pres = strings.Join(seg, ".") + pres[i:]

	v := verifySDJWT(pres, defaultOpts(issuerKey))
	mustCheck(t, v, "Issuer signature valid", false)
	if v.Valid {
		t.Errorf("tampered signature must not be valid")
	}
}

func TestVerifyNoIssuerKey(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)
	pres, _ := buildPresentation(sdjwt, holderKey, "ES256", testAud, testNonce)

	opts := defaultOpts(issuerKey)
	opts.IssuerKey = nil
	v := verifySDJWT(pres, opts)
	mustCheck(t, v, "Issuer signature valid", false)
}

func TestVerifyAlgNoneRejected(t *testing.T) {
	holderKey := ecKey(t)
	// Forge an issuer JWT with alg "none" and an empty signature.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"dc+sd-jwt","alg":"none"}`))
	holderJWK, _ := publicJWK(holderKey)
	pb, _ := json.Marshal(map[string]any{"iss": testIss, "cnf": map[string]any{"jwk": holderJWK}})
	pl := base64.RawURLEncoding.EncodeToString(pb)
	sdjwt := hdr + "." + pl + ".~"
	pres, _ := buildPresentation(sdjwt, holderKey, "ES256", testAud, testNonce)

	v := verifySDJWT(pres, sdVerifyOptions{RequireKeyBinding: true, ExpectedAudience: testAud, ExpectedNonce: testNonce})
	mustCheck(t, v, "Issuer signing alg is secure", false)
	if v.Valid {
		t.Errorf("alg none must never be valid")
	}
}

func TestVerifyUnreferencedDisclosure(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, disclosures := buildCredential(t, issuerKey, holderKey)
	// Inject an extra disclosure whose digest is in no _sd array.
	extra, _ := disclosure(t, "saltX", "rogue", "value")
	i := strings.LastIndex(sdjwt, "~")
	sdjwt = sdjwt[:i] + "~" + extra + "~"
	_ = disclosures

	pres, _ := buildPresentation(sdjwt, holderKey, "ES256", testAud, testNonce)
	v := verifySDJWT(pres, defaultOpts(issuerKey))
	mustCheck(t, v, "Disclosures verify against digests", false)
}

func TestVerifyKeyBindingRequiredButAbsent(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey) // bare SD-JWT, no KB

	v := verifySDJWT(sdjwt, defaultOpts(issuerKey))
	mustCheck(t, v, "Key Binding present", false)
	if v.Valid {
		t.Errorf("missing required KB must be invalid")
	}
}

func TestVerifyKeyBindingWrongTyp(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)
	if !strings.HasSuffix(sdjwt, "~") {
		sdjwt += "~"
	}
	// Hand-build a KB-JWT with the wrong typ.
	header := map[string]any{"typ": "JWT", "alg": "ES256"}
	claims := map[string]any{"iat": time.Now().Unix(), "aud": testAud, "nonce": testNonce, "sd_hash": b64sha256(sdjwt)}
	kb, _ := encodeJWT(holderKey, "ES256", header, claims)
	pres := sdjwt + kb

	v := verifySDJWT(pres, defaultOpts(issuerKey))
	mustCheck(t, v, "KB-JWT typ is kb+jwt", false)
}

func TestVerifyKeyBindingWrongHolderKey(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)
	attacker := ecKey(t) // signs the KB but isn't the bound key
	pres, _ := buildPresentation(sdjwt, attacker, "ES256", testAud, testNonce)

	v := verifySDJWT(pres, defaultOpts(issuerKey))
	mustCheck(t, v, "KB-JWT signature valid", false)
	if v.Valid {
		t.Errorf("KB signed by non-bound key must be invalid")
	}
}

func TestVerifyKeyBindingNonceAndAud(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)

	presBadNonce, _ := buildPresentation(sdjwt, holderKey, "ES256", testAud, "wrong-nonce")
	v := verifySDJWT(presBadNonce, defaultOpts(issuerKey))
	mustCheck(t, v, "KB-JWT nonce matches", false)

	presBadAud, _ := buildPresentation(sdjwt, holderKey, "ES256", "https://evil.example", testNonce)
	v = verifySDJWT(presBadAud, defaultOpts(issuerKey))
	mustCheck(t, v, "KB-JWT aud matches verifier", false)
}

func TestVerifyKeyBindingSdHashMismatch(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)
	pres, _ := buildPresentation(sdjwt, holderKey, "ES256", testAud, testNonce)

	// Drop a disclosure after the KB-JWT was computed → sd_hash no longer matches.
	parts := strings.Split(pres, "~")
	// parts: issuerJWT, d1, d2, d3, KB
	kb := parts[len(parts)-1]
	tampered := parts[0] + "~" + strings.Join(parts[1:len(parts)-2], "~") + "~" + kb
	v := verifySDJWT(tampered, defaultOpts(issuerKey))
	mustCheck(t, v, "KB-JWT sd_hash matches", false)
}

func TestVerifyKeyBindingIatOutOfWindow(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	sdjwt, _ := buildCredential(t, issuerKey, holderKey)
	pres, _ := buildPresentation(sdjwt, holderKey, "ES256", testAud, testNonce)

	opts := defaultOpts(issuerKey)
	opts.Now = time.Now().Add(time.Hour) // KB iat is ~now, far outside a 5m window
	v := verifySDJWT(pres, opts)
	mustCheck(t, v, "KB-JWT iat within window", false)
}

func TestVerifyExpiredIssuerJWT(t *testing.T) {
	issuerKey, holderKey := ecKey(t), ecKey(t)
	holderJWK, _ := publicJWK(holderKey)
	header := map[string]any{"typ": "dc+sd-jwt", "alg": "ES256"}
	payload := map[string]any{
		"iss": testIss,
		"exp": float64(time.Now().Add(-time.Hour).Unix()),
		"cnf": map[string]any{"jwk": holderJWK},
	}
	issuerJWT, _ := encodeJWT(issuerKey, "ES256", header, payload)
	pres, _ := buildPresentation(issuerJWT+"~", holderKey, "ES256", testAud, testNonce)

	v := verifySDJWT(pres, defaultOpts(issuerKey))
	mustCheck(t, v, "Issuer JWT not expired", false)
}

func mangle(s string) string {
	if s == "" {
		return "AAAA"
	}
	b := []byte(s)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

func dumpChecks(v sdVerification) string {
	var b strings.Builder
	for _, c := range v.Checks {
		status := "ok"
		if !c.OK {
			status = "FAIL"
		}
		b.WriteString("  [" + status + "] " + c.Name + " — " + c.Detail + "\n")
	}
	return b.String()
}
