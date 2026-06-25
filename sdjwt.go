package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// sdVerifyOptions configures an SD-JWT / SD-JWT+KB verification (spec §7.1, §7.3).
type sdVerifyOptions struct {
	// IssuerKey verifies the Issuer-signed JWT signature. If nil, the signature
	// check is reported as not performed (and the verification is not valid).
	IssuerKey crypto.PublicKey
	// RequireKeyBinding enforces §7.3: a Key Binding JWT must be present and valid.
	RequireKeyBinding bool
	// ExpectedAudience / ExpectedNonce are matched against the KB-JWT aud/nonce.
	ExpectedAudience string
	ExpectedNonce    string
	// IatLeeway is the acceptable window around Now for the KB-JWT iat claim.
	IatLeeway time.Duration
	// Now is the reference time (zero means time.Now()).
	Now time.Time
}

// sdVerification is the result of verifying an SD-JWT presentation: a per-step
// verdict (rendered like any other credential validation) plus the processed
// (disclosed) payload from §7.1.
type sdVerification struct {
	credentialValidation
	Payload map[string]any
}

// secureJWSAlgs are the signature algorithms accepted for issuer and holder
// signatures. "none" is deliberately absent (§7.3 step 5.2, [RFC8725]).
var secureJWSAlgs = map[string]bool{
	"ES256": true, "ES384": true, "ES512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"RS256": true, "RS384": true, "RS512": true,
	"EdDSA": true,
}

// sdVerificationSteps is the canonical ordered list of §7.1/§7.3 verification
// steps and what a valid presentation requires for each. It is the single
// source of truth for the verdict table, used to render every step as failed
// when the flow never produced a presentation to verify.
var sdVerificationSteps = []struct{ Name, Expected string }{
	{"Issuer key resolved", "a public key published at <iss>/.well-known/jwt-vc-issuer"},
	{"Parse SD-JWT", "<issuer-jwt>~<disclosure>~…~[kb-jwt]"},
	{"Issuer JWT well-formed", "three base64url segments header.payload.signature"},
	{"Issuer signing alg is secure", "a non-\"none\" JWS algorithm deemed secure ([RFC8725])"},
	{"Issuer signature valid", "signature verifies against the issuer's published key"},
	{"Issuer JWT not expired", "exp in the future"},
	{"Disclosures verify against digests", "every disclosure matches exactly one digest; no digest appears twice"},
	{"Holder key present in cnf", "a cnf.jwk in the Issuer-signed payload (§4.1.2)"},
	{"KB-JWT well-formed", "three base64url segments"},
	{"KB-JWT typ is kb+jwt", "kb+jwt (§4.3)"},
	{"KB-JWT alg is secure", "a non-\"none\" secure JWS algorithm"},
	{"KB-JWT signature valid", "signature verifies against cnf.jwk"},
	{"KB-JWT iat within window", "iat close to now (replay protection)"},
	{"KB-JWT aud matches verifier", "this verifier's identifier"},
	{"KB-JWT nonce matches", "the nonce issued for this transaction"},
	{"KB-JWT sd_hash matches", "base64url(SHA-256) over <issuer-jwt>~<disclosures>~ (§4.3.1)"},
}

// notRunSDVerification returns the full step table with every step marked failed
// (carrying reason as the actual value), for display when no presentation could
// be verified (e.g. issuance failed earlier in the flow).
func notRunSDVerification(reason string) *credentialValidation {
	checks := make([]credentialCheck, len(sdVerificationSteps))
	for i, s := range sdVerificationSteps {
		checks[i] = credentialCheck{Name: s.Name, OK: false, Detail: reason, Expected: s.Expected}
	}
	return &credentialValidation{Valid: false, Checks: checks}
}

// verifySDJWT runs the full Verifier procedure of §7.1 (and §7.3 when Key
// Binding is required or a KB-JWT is present), returning a per-step verdict and
// the disclosed payload.
func verifySDJWT(raw string, opts sdVerifyOptions) sdVerification {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	var checks []credentialCheck
	add := func(name string, ok bool, detail, expected string) {
		if detail == "" {
			detail = "(none)"
		}
		checks = append(checks, credentialCheck{Name: name, OK: ok, Detail: detail, Expected: expected})
	}
	fail := func() sdVerification {
		valid := true
		for _, c := range checks {
			if !c.OK {
				valid = false
			}
		}
		return sdVerification{credentialValidation{Valid: valid, Checks: checks}, nil}
	}

	// §7.3 step 3 / §7.1: separate the presentation into the Issuer-signed JWT,
	// the Disclosures, and an optional KB-JWT.
	issuerJWT, disclosures, kbJWT, sdHashInput, err := splitPresentation(raw)
	if err != nil {
		add("Parse SD-JWT", false, err.Error(), "<issuer-jwt>~<disclosure>~…~[kb-jwt]")
		return fail()
	}
	add("Parse SD-JWT", true, fmt.Sprintf("%d disclosure(s), key binding: %t", len(disclosures), kbJWT != ""),
		"<issuer-jwt>~<disclosure>~…~[kb-jwt]")

	// §7.1: validate the Issuer-signed JWT.
	header, payload, signingInput, sig, err := parseJWT(issuerJWT)
	if err != nil {
		add("Issuer JWT well-formed", false, err.Error(), "three base64url segments header.payload.signature")
		return fail()
	}
	add("Issuer JWT well-formed", true, "valid", "three base64url segments header.payload.signature")

	issAlg, _ := header["alg"].(string)
	add("Issuer signing alg is secure", secureJWSAlgs[issAlg], issAlg,
		"a non-\"none\" JWS algorithm deemed secure ([RFC8725])")

	if opts.IssuerKey == nil {
		add("Issuer signature valid", false, "no issuer key available to verify",
			"signature verifies against the issuer's published key")
	} else if !secureJWSAlgs[issAlg] {
		add("Issuer signature valid", false, "refusing to verify with insecure alg "+issAlg,
			"signature verifies against the issuer's published key")
	} else if err := verifyJWS(signingInput, sig, issAlg, opts.IssuerKey); err != nil {
		add("Issuer signature valid", false, err.Error(),
			"signature verifies against the issuer's published key")
	} else {
		add("Issuer signature valid", true, "verified", "signature verifies against the issuer's published key")
	}

	if v, ok := payload["exp"].(float64); ok {
		expOK := now.Before(time.Unix(int64(v), 0))
		add("Issuer JWT not expired", expOK, presentMissing(expOK, "valid", "expired"), "exp in the future")
	}
	if v, ok := payload["nbf"].(float64); ok {
		nbfOK := !now.Before(time.Unix(int64(v), 0))
		add("Issuer JWT active (nbf)", nbfOK, presentMissing(nbfOK, "active", "not yet valid"), "nbf in the past")
	}

	// §7.1: process the Disclosures against the payload digests and reconstruct
	// the disclosed payload.
	processed, derr := processDisclosures(payload, disclosures)
	if derr != nil {
		add("Disclosures verify against digests", false, derr.Error(),
			"every disclosure matches exactly one digest; no digest appears twice")
		return fail()
	}
	add("Disclosures verify against digests", true, fmt.Sprintf("%d disclosure(s) reconstructed", len(disclosures)),
		"every disclosure matches exactly one digest; no digest appears twice")

	// §7.3: Key Binding.
	if opts.RequireKeyBinding && kbJWT == "" {
		// §7.3 step 2: required but Holder presented a bare SD-JWT.
		add("Key Binding present", false, "no KB-JWT in presentation",
			"an SD-JWT+KB (Key Binding required by policy)")
		return fail()
	}
	if kbJWT != "" {
		verifyKeyBinding(kbJWT, processed, sdHashInput, opts, now, add)
	}

	valid := true
	for _, c := range checks {
		if !c.OK {
			valid = false
		}
	}
	return sdVerification{credentialValidation{Valid: valid, Checks: checks}, processed}
}

// verifyKeyBinding runs §7.3 step 5 against a Key Binding JWT.
func verifyKeyBinding(kbJWT string, payload map[string]any, sdHashInput string, opts sdVerifyOptions, now time.Time, add func(string, bool, string, string)) {
	// §7.3 step 5.1: determine the Holder public key from cnf (§4.1.2).
	holderKey, kerr := holderKeyFromCnf(payload)
	add("Holder key present in cnf", kerr == nil, errOr(kerr, "cnf.jwk parsed"),
		"a cnf.jwk in the Issuer-signed payload (§4.1.2)")

	hdr, kbClaims, signingInput, sig, perr := parseJWT(kbJWT)
	if perr != nil {
		add("KB-JWT well-formed", false, perr.Error(), "three base64url segments")
		return
	}
	add("KB-JWT well-formed", true, "valid", "three base64url segments")

	// §7.3 step 5.4: typ must be kb+jwt.
	typ, _ := hdr["typ"].(string)
	add("KB-JWT typ is kb+jwt", typ == "kb+jwt", typ, "kb+jwt (§4.3)")

	// §7.3 step 5.2: secure algorithm, never "none".
	alg, _ := hdr["alg"].(string)
	add("KB-JWT alg is secure", secureJWSAlgs[alg], alg, "a non-\"none\" secure JWS algorithm")

	// §7.3 step 5.3: validate the signature with the Holder key.
	if holderKey == nil {
		add("KB-JWT signature valid", false, "no holder key", "signature verifies against cnf.jwk")
	} else if !secureJWSAlgs[alg] {
		add("KB-JWT signature valid", false, "refusing to verify with insecure alg "+alg,
			"signature verifies against cnf.jwk")
	} else if err := verifyJWS(signingInput, sig, alg, holderKey); err != nil {
		add("KB-JWT signature valid", false, err.Error(), "signature verifies against cnf.jwk")
	} else {
		add("KB-JWT signature valid", true, "verified", "signature verifies against cnf.jwk")
	}

	// §7.3 step 5.5: iat within an acceptable window.
	iatOK, iatDetail := false, "missing"
	if v, ok := kbClaims["iat"].(float64); ok {
		iat := time.Unix(int64(v), 0)
		leeway := opts.IatLeeway
		if leeway == 0 {
			leeway = 5 * time.Minute
		}
		iatOK = !iat.After(now.Add(leeway)) && !iat.Before(now.Add(-leeway))
		iatDetail = presentMissing(iatOK, "within window", "outside window")
	}
	add("KB-JWT iat within window", iatOK, iatDetail, "iat close to now (replay protection)")

	// §7.3 step 5.6: nonce and aud bind to this transaction/Verifier.
	aud := audAsString(kbClaims["aud"])
	audOK := opts.ExpectedAudience == "" || aud == opts.ExpectedAudience
	add("KB-JWT aud matches verifier", audOK, aud, expectedOr(opts.ExpectedAudience, "this verifier's identifier"))

	nonce, _ := kbClaims["nonce"].(string)
	nonceOK := opts.ExpectedNonce == "" || nonce == opts.ExpectedNonce
	add("KB-JWT nonce matches", nonceOK, nonce, expectedOr(opts.ExpectedNonce, "the nonce issued for this transaction"))

	// §7.3 step 5.7: sd_hash matches the digest over Issuer-signed JWT + Disclosures.
	sdHash, _ := kbClaims["sd_hash"].(string)
	wantHash := b64sha256(sdHashInput)
	add("KB-JWT sd_hash matches", sdHash == wantHash, sdHash, "base64url(SHA-256) over <issuer-jwt>~<disclosures>~ (§4.3.1)")
}

// splitPresentation separates a presentation into the Issuer-signed JWT, the
// Disclosures, an optional KB-JWT, and the sd_hash input (everything up to and
// including the last "~" before the KB-JWT).
func splitPresentation(raw string) (issuerJWT string, disclosures []string, kbJWT, sdHashInput string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, "", "", fmt.Errorf("empty presentation")
	}
	parts := strings.Split(raw, "~")
	if len(parts) < 2 {
		return "", nil, "", "", fmt.Errorf("not an SD-JWT (no \"~\" separator)")
	}
	issuerJWT = parts[0]
	if issuerJWT == "" {
		return "", nil, "", "", fmt.Errorf("missing issuer-signed JWT")
	}
	middle := parts[1:]
	// A trailing "~" yields a final empty element → bare SD-JWT (no KB-JWT).
	// Otherwise the final element is the KB-JWT.
	last := middle[len(middle)-1]
	if last == "" {
		disclosures = nonEmpty(middle[:len(middle)-1])
		sdHashInput = raw // already ends with "~"
	} else {
		kbJWT = last
		disclosures = nonEmpty(middle[:len(middle)-1])
		sdHashInput = raw[:strings.LastIndex(raw, "~")+1]
	}
	return issuerJWT, disclosures, kbJWT, sdHashInput, nil
}

func nonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parseJWT splits a compact JWS, decoding the header and payload JSON and
// returning the signing input and raw signature for verification.
func parseJWT(jwt string) (header, payload map[string]any, signingInput string, sig []byte, err error) {
	seg := strings.Split(jwt, ".")
	if len(seg) != 3 {
		return nil, nil, "", nil, fmt.Errorf("compact JWS must have 3 segments, got %d", len(seg))
	}
	hb, err := base64.RawURLEncoding.DecodeString(seg[0])
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("decode header: %w", err)
	}
	pb, err := base64.RawURLEncoding.DecodeString(seg[1])
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("decode payload: %w", err)
	}
	sig, err = base64.RawURLEncoding.DecodeString(seg[2])
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("decode signature: %w", err)
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, nil, "", nil, fmt.Errorf("parse header JSON: %w", err)
	}
	if err := json.Unmarshal(pb, &payload); err != nil {
		return nil, nil, "", nil, fmt.Errorf("parse payload JSON: %w", err)
	}
	return header, payload, seg[0] + "." + seg[1], sig, nil
}

// processDisclosures reconstructs the disclosed payload (§7.1): it matches every
// Disclosure to a digest under "_sd" (object members) or "..." (array
// elements), enforcing that each digest occurs at most once and every
// Disclosure is used exactly once.
func processDisclosures(payload map[string]any, disclosures []string) (map[string]any, error) {
	hashAlg := "sha-256"
	if a, ok := payload["_sd_alg"].(string); ok && a != "" {
		hashAlg = a
	}
	if !supportedHashAlg(hashAlg) {
		return nil, fmt.Errorf("unsupported _sd_alg %q", hashAlg)
	}

	// Map each disclosure's digest to its decoded contents.
	type disc struct {
		raw      string
		array    []any
		isObject bool // [salt, name, value] vs [salt, value]
	}
	byDigest := map[string]*disc{}
	for _, d := range disclosures {
		digest, err := sdDigest(hashAlg, d)
		if err != nil {
			return nil, err
		}
		if _, dup := byDigest[digest]; dup {
			return nil, fmt.Errorf("two disclosures share digest %s", digest)
		}
		db, err := base64.RawURLEncoding.DecodeString(d)
		if err != nil {
			return nil, fmt.Errorf("disclosure is not base64url: %w", err)
		}
		var arr []any
		if err := json.Unmarshal(db, &arr); err != nil {
			return nil, fmt.Errorf("disclosure is not a JSON array: %w", err)
		}
		switch len(arr) {
		case 3:
			if _, ok := arr[1].(string); !ok {
				return nil, fmt.Errorf("object disclosure claim name is not a string")
			}
			byDigest[digest] = &disc{raw: d, array: arr, isObject: true}
		case 2:
			byDigest[digest] = &disc{raw: d, array: arr, isObject: false}
		default:
			return nil, fmt.Errorf("disclosure must have 2 or 3 elements, got %d", len(arr))
		}
	}

	used := map[string]bool{}
	seen := map[string]bool{} // digests encountered while walking the payload

	var walk func(node any) (any, error)
	walk = func(node any) (any, error) {
		switch n := node.(type) {
		case map[string]any:
			out := map[string]any{}
			// Reconstruct selectively-disclosed members from "_sd".
			if sdRaw, ok := n["_sd"]; ok {
				sdArr, ok := sdRaw.([]any)
				if !ok {
					return nil, fmt.Errorf("_sd is not an array")
				}
				for _, item := range sdArr {
					digest, ok := item.(string)
					if !ok {
						return nil, fmt.Errorf("_sd contains a non-string digest")
					}
					if seen[digest] {
						return nil, fmt.Errorf("digest %s appears more than once", digest)
					}
					seen[digest] = true
					d, ok := byDigest[digest]
					if !ok {
						continue // not disclosed by the Holder; skip
					}
					if !d.isObject {
						return nil, fmt.Errorf("array-element disclosure referenced from _sd")
					}
					used[digest] = true
					name := d.array[1].(string)
					if name == "_sd" || name == "..." {
						return nil, fmt.Errorf("disclosure uses reserved claim name %q", name)
					}
					if _, clash := n[name]; clash {
						return nil, fmt.Errorf("disclosed claim %q clashes with a clear-text claim", name)
					}
					if _, clash := out[name]; clash {
						return nil, fmt.Errorf("disclosed claim %q declared twice", name)
					}
					val, err := walk(d.array[2])
					if err != nil {
						return nil, err
					}
					out[name] = val
				}
			}
			for k, v := range n {
				if k == "_sd" || k == "_sd_alg" {
					continue
				}
				if _, clash := out[k]; clash {
					return nil, fmt.Errorf("claim %q clashes with a disclosed claim", k)
				}
				vv, err := walk(v)
				if err != nil {
					return nil, err
				}
				out[k] = vv
			}
			return out, nil
		case []any:
			var out []any
			for _, elem := range n {
				if m, ok := elem.(map[string]any); ok && len(m) == 1 {
					if digest, ok := m["..."].(string); ok {
						if seen[digest] {
							return nil, fmt.Errorf("digest %s appears more than once", digest)
						}
						seen[digest] = true
						d, ok := byDigest[digest]
						if !ok {
							continue // undisclosed array element; omit
						}
						if d.isObject {
							return nil, fmt.Errorf("object disclosure referenced from an array element")
						}
						used[digest] = true
						val, err := walk(d.array[1])
						if err != nil {
							return nil, err
						}
						out = append(out, val)
						continue
					}
				}
				vv, err := walk(elem)
				if err != nil {
					return nil, err
				}
				out = append(out, vv)
			}
			return out, nil
		default:
			return node, nil
		}
	}

	result, err := walk(payload)
	if err != nil {
		return nil, err
	}
	for digest := range byDigest {
		if !used[digest] {
			return nil, fmt.Errorf("disclosure %s is not referenced by any digest", digest)
		}
	}
	return result.(map[string]any), nil
}

// holderKeyFromCnf extracts the Holder's public key from the cnf.jwk member
// (§4.1.2).
func holderKeyFromCnf(payload map[string]any) (crypto.PublicKey, error) {
	cnf, ok := payload["cnf"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no cnf claim")
	}
	jwk, ok := cnf["jwk"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no cnf.jwk")
	}
	return jwkToPublicKey(jwk)
}

// jwkToPublicKey converts an RSA, EC, or OKP (Ed25519) JWK to a crypto.PublicKey.
func jwkToPublicKey(jwk map[string]any) (crypto.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "RSA":
		nb, err := b64uint(jwk["n"])
		if err != nil {
			return nil, fmt.Errorf("jwk n: %w", err)
		}
		eb, err := b64uint(jwk["e"])
		if err != nil {
			return nil, fmt.Errorf("jwk e: %w", err)
		}
		return &rsa.PublicKey{N: nb, E: int(eb.Int64())}, nil
	case "EC":
		crv, _ := jwk["crv"].(string)
		curve, err := curveByName(crv)
		if err != nil {
			return nil, err
		}
		x, err := b64uint(jwk["x"])
		if err != nil {
			return nil, fmt.Errorf("jwk x: %w", err)
		}
		y, err := b64uint(jwk["y"])
		if err != nil {
			return nil, fmt.Errorf("jwk y: %w", err)
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case "OKP":
		crv, _ := jwk["crv"].(string)
		if crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", crv)
		}
		xs, _ := jwk["x"].(string)
		xb, err := base64.RawURLEncoding.DecodeString(xs)
		if err != nil {
			return nil, fmt.Errorf("jwk x: %w", err)
		}
		if len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bad Ed25519 key length %d", len(xb))
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("unsupported kty %q", kty)
	}
}

// verifyJWS verifies a compact-JWS signature for the given algorithm.
func verifyJWS(signingInput string, sig []byte, alg string, pub crypto.PublicKey) error {
	h, hashFn := hashForAlg(alg)
	if alg == "EdDSA" {
		key, ok := pub.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("EdDSA requires an Ed25519 key, got %T", pub)
		}
		if !ed25519.Verify(key, []byte(signingInput), sig) {
			return fmt.Errorf("signature does not verify")
		}
		return nil
	}
	hashFn.Write([]byte(signingInput))
	digest := hashFn.Sum(nil)

	switch alg[:2] {
	case "PS":
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires an RSA key, got %T", alg, pub)
		}
		return rsa.VerifyPSS(key, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h})
	case "RS":
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires an RSA key, got %T", alg, pub)
		}
		return rsa.VerifyPKCS1v15(key, h, digest, sig)
	case "ES":
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires an EC key, got %T", alg, pub)
		}
		size := (key.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return fmt.Errorf("bad ECDSA signature length %d, want %d", len(sig), 2*size)
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(key, digest, r, s) {
			return fmt.Errorf("signature does not verify")
		}
		return nil
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
}

func hashForAlg(alg string) (crypto.Hash, hash.Hash) {
	switch {
	case strings.HasSuffix(alg, "384"):
		return crypto.SHA384, sha512.New384()
	case strings.HasSuffix(alg, "512"):
		return crypto.SHA512, sha512.New()
	default:
		return crypto.SHA256, sha256.New()
	}
}

func curveByName(name string) (elliptic.Curve, error) {
	switch name {
	case "P-256":
		return elliptic.P256(), nil
	case "P-384":
		return elliptic.P384(), nil
	case "P-521":
		return elliptic.P521(), nil
	default:
		return nil, fmt.Errorf("unsupported EC curve %q", name)
	}
}

func supportedHashAlg(a string) bool {
	switch a {
	case "sha-256", "sha-384", "sha-512":
		return true
	}
	return false
}

func sdDigest(alg, disclosure string) (string, error) {
	var sum []byte
	switch alg {
	case "sha-256":
		s := sha256.Sum256([]byte(disclosure))
		sum = s[:]
	case "sha-384":
		s := sha512.Sum384([]byte(disclosure))
		sum = s[:]
	case "sha-512":
		s := sha512.Sum512([]byte(disclosure))
		sum = s[:]
	default:
		return "", fmt.Errorf("unsupported _sd_alg %q", alg)
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

func b64sha256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func b64uint(v any) (*big.Int, error) {
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("not a string")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

// audAsString returns the aud claim as a single string (it may be a string or a
// single-element array).
func audAsString(v any) string {
	switch a := v.(type) {
	case string:
		return a
	case []any:
		if len(a) == 1 {
			if s, ok := a[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

// signKeyBindingJWT builds a Key Binding JWT (§4.3): header typ "kb+jwt", and
// claims iat, aud, nonce, and sd_hash over the SD-JWT (§4.3.1).
func signKeyBindingJWT(key crypto.Signer, alg, aud, nonce, sdHashInput string) (string, error) {
	header := map[string]any{"typ": "kb+jwt", "alg": alg}
	claims := map[string]any{
		"iat":     time.Now().Unix(),
		"aud":     aud,
		"nonce":   nonce,
		"sd_hash": b64sha256(sdHashInput),
	}
	return encodeJWT(key, alg, header, claims)
}

// buildPresentation turns a bare SD-JWT into an SD-JWT+KB by appending a Key
// Binding JWT bound to aud and nonce (§5.3). The Holder key must be the one in
// the credential's cnf.jwk.
func buildPresentation(sdjwt string, holderKey crypto.Signer, alg, aud, nonce string) (string, error) {
	sdjwt = strings.TrimSpace(sdjwt)
	if !strings.HasSuffix(sdjwt, "~") {
		sdjwt += "~"
	}
	kb, err := signKeyBindingJWT(holderKey, alg, aud, nonce, sdjwt)
	if err != nil {
		return "", err
	}
	return sdjwt + kb, nil
}

// jwtVCIssuerMetadata is the JWT VC Issuer Metadata document served at
// /.well-known/jwt-vc-issuer.
type jwtVCIssuerMetadata struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
	JWKS    struct {
		Keys []map[string]any `json:"keys"`
	} `json:"jwks"`
}

// resolveIssuerKey fetches the issuer's published keys (JWT VC Issuer Metadata)
// and returns the one whose kid matches the SD-JWT header (or the sole key).
func resolveIssuerKey(ctx context.Context, client *http.Client, iss, kid string) (crypto.PublicKey, error) {
	if iss == "" {
		return nil, fmt.Errorf("credential has no iss claim")
	}
	base := strings.TrimRight(iss, "/")
	var meta jwtVCIssuerMetadata
	if err := fetchJSON(ctx, client, base+"/.well-known/jwt-vc-issuer", &meta); err != nil {
		return nil, fmt.Errorf("fetch jwt-vc-issuer metadata: %w", err)
	}
	keys := meta.JWKS.Keys
	if len(keys) == 0 && meta.JWKSURI != "" {
		var jwks struct {
			Keys []map[string]any `json:"keys"`
		}
		if err := fetchJSON(ctx, client, meta.JWKSURI, &jwks); err != nil {
			return nil, fmt.Errorf("fetch jwks_uri: %w", err)
		}
		keys = jwks.Keys
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("issuer published no keys")
	}
	if kid != "" {
		for _, k := range keys {
			if k["kid"] == kid {
				return jwkToPublicKey(k)
			}
		}
	}
	return jwkToPublicKey(keys[0])
}

// issuerRefs pulls the iss claim and header kid from a compact Issuer-signed JWT
// (best effort; used to resolve the verification key).
func issuerRefs(issuerJWT string) (iss, kid string) {
	header, payload, _, _, err := parseJWT(issuerJWT)
	if err != nil {
		return "", ""
	}
	iss, _ = payload["iss"].(string)
	kid, _ = header["kid"].(string)
	return iss, kid
}

func errOr(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}

func expectedOr(want, fallback string) string {
	if want != "" {
		return want
	}
	return fallback
}
