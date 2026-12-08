// Package lokoonauth validates Lokoon IAM access tokens and fetches machine-to-machine tokens.
//
// Standard library only. Validator accepts RS256/ES256 only (fixed allowlist, so no alg
// confusion), checks iss, aud, exp/nbf (30 s leeway) and rejects ID tokens. Keys come from a
// cached JWKS that refetches on an unknown kid (key rotation), at most every 10 s, and keeps
// serving cached keys while the IdP is down.
//
//	v := lokoonauth.NewValidator(lokoonauth.NewConfig("https://auth.lokoon.com/realms/lokoon", "lokoon-places-api"))
//	http.Handle("/api/", v.Middleware(handler))
//	// in handler: p := lokoonauth.FromContext(r.Context()); p.HasRole("places.admin")
package lokoonauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrMissing     = errors.New("bearer token is missing")
	ErrMalformed   = errors.New("malformed token")
	ErrAlgorithm   = errors.New("algorithm not allowed")
	ErrUnknownKey  = errors.New("signing key not found in JWKS")
	ErrSignature   = errors.New("signature verification failed")
	ErrExpired     = errors.New("token has expired")
	ErrNotYetValid = errors.New("token is not yet valid")
	ErrIssuer      = errors.New("untrusted issuer")
	ErrAudience    = errors.New("audience not accepted")
	ErrTokenType   = errors.New("token type not accepted")
	ErrUpstream    = errors.New("identity provider error")
	ErrRejected    = errors.New("token rejected by policy") // Config.Check returned an error
	ErrForbidden   = errors.New("insufficient role or scope")
)

type Config struct {
	Issuer             string
	Audiences          []string // token aud must contain at least one
	JWKSURL            string   // default {Issuer}/protocol/openid-connect/certs
	Leeway             time.Duration
	JWKSTTL            time.Duration
	MinRefreshInterval time.Duration
	HTTPClient         *http.Client
	// Check runs after all standard checks pass; an error rejects the token (wrapped in
	// ErrRejected). Use it for tenant pinning, required MFA (p.Claims["acr"]) and the like.
	Check func(*Principal) error
}

// Discover builds a Config from the issuer's OIDC discovery document (jwks_uri included),
// so the SDK works with any path layout the IdP publishes.
func Discover(ctx context.Context, issuer, audience string) (Config, error) {
	cfg := NewConfig(issuer, audience)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return cfg, err
	}
	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return cfg, fmt.Errorf("%w: discovery: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return cfg, fmt.Errorf("%w: discovery returned %d", ErrUpstream, resp.StatusCode)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return cfg, fmt.Errorf("%w: discovery: %v", ErrUpstream, err)
	}
	// OIDC Discovery 4.3: the document must name the issuer we asked for.
	if strings.TrimRight(doc.Issuer, "/") != cfg.Issuer || doc.JWKSURI == "" {
		return cfg, fmt.Errorf("%w: discovery issuer mismatch", ErrIssuer)
	}
	cfg.JWKSURL = doc.JWKSURI
	return cfg, nil
}

func NewConfig(issuer, audience string) Config {
	issuer = strings.TrimRight(issuer, "/")
	return Config{
		Issuer:             issuer,
		Audiences:          []string{audience},
		JWKSURL:            issuer + "/protocol/openid-connect/certs",
		Leeway:             30 * time.Second,
		JWKSTTL:            5 * time.Minute,
		MinRefreshInterval: 10 * time.Second,
		HTTPClient:         &http.Client{Timeout: 5 * time.Second},
	}
}

// Principal is the authenticated caller built from a validated access token.
type Principal struct {
	Subject           string
	GlobalUserID      string
	ClientID          string
	Username          string
	Email             string
	EmailVerified     bool
	Scopes            map[string]bool
	RealmRoles        map[string]bool
	ClientRoles       map[string]map[string]bool
	OrganizationID    string
	OrganizationRoles map[string]bool
	Permissions       map[string]bool
	Claims            map[string]any
}

// HasRole checks realm and organization roles. Client roles only count through
// HasClientRole: a role named "admin" on some other app's client must not pass here.
func (p *Principal) HasRole(role string) bool {
	return p.RealmRoles[role] || p.OrganizationRoles[role]
}

func (p *Principal) HasAnyRole(roles ...string) bool {
	for _, r := range roles {
		if p.HasRole(r) {
			return true
		}
	}
	return false
}

func (p *Principal) HasClientRole(client, role string) bool { return p.ClientRoles[client][role] }
func (p *Principal) HasScope(scope string) bool             { return p.Scopes[scope] }

type jwk struct {
	Kty, Kid, N, E, Crv, X, Y string
}

type key struct {
	alg string
	pub crypto.PublicKey
}

type Validator struct {
	cfg         Config
	mu          sync.RWMutex
	keys        map[string]key
	fetched     time.Time
	lastAttempt time.Time
	refresh     sync.Mutex
}

func NewValidator(cfg Config) *Validator {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Validator{cfg: cfg, keys: map[string]key{}}
}

var b64 = base64.RawURLEncoding

// Validate accepts a raw token or an Authorization header value ("Bearer ...").
func (v *Validator) Validate(ctx context.Context, token string) (*Principal, error) {
	token = strings.TrimSpace(token)
	if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") { // scheme is case-insensitive
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		return nil, ErrMissing
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrMalformed)
	}
	var hdr struct{ Alg, Kid string }
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithm, hdr.Alg)
	}
	if hdr.Kid == "" {
		return nil, fmt.Errorf("%w: missing kid", ErrMalformed)
	}
	k, err := v.key(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	if k.alg != hdr.Alg {
		return nil, fmt.Errorf("%w: %s with %s key", ErrAlgorithm, hdr.Alg, k.alg)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !verify(k, digest[:], sig) {
		return nil, ErrSignature
	}

	var c map[string]any
	if err := decodeSegment(parts[1], &c); err != nil {
		return nil, err
	}
	if err := v.checkClaims(c); err != nil {
		return nil, err
	}
	p, err := principal(c)
	if err != nil || v.cfg.Check == nil {
		return p, err
	}
	if err := v.cfg.Check(p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	return p, nil
}

func verify(k key, digest, sig []byte) bool {
	switch pub := k.pub.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) == nil
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(pub, digest, r, s)
	}
	return false
}

func (v *Validator) checkClaims(c map[string]any) error {
	now := time.Now()
	if iss, _ := c["iss"].(string); iss != v.cfg.Issuer {
		return ErrIssuer
	}
	if !audienceOK(c["aud"], v.cfg.Audiences) {
		return ErrAudience
	}
	exp, ok := c["exp"].(float64)
	if !ok {
		return fmt.Errorf("%w: missing exp", ErrMalformed)
	}
	if now.After(time.Unix(int64(exp), 0).Add(v.cfg.Leeway)) {
		return ErrExpired
	}
	if nbf, ok := c["nbf"].(float64); ok && now.Add(v.cfg.Leeway).Before(time.Unix(int64(nbf), 0)) {
		return ErrNotYetValid
	}
	// Access tokens only: an ID token has the same signer, issuer and often audience.
	typ, _ := c["typ"].(string)
	switch strings.ToLower(typ) {
	case "", "bearer", "at+jwt", "jwt":
	default:
		return fmt.Errorf("%w: %q", ErrTokenType, typ)
	}
	_, atHash := c["at_hash"]
	_, nonce := c["nonce"]
	_, scope := c["scope"]
	if atHash || (nonce && !scope) {
		return fmt.Errorf("%w: ID token", ErrTokenType)
	}
	return nil
}

func audienceOK(aud any, accepted []string) bool {
	var got []string
	switch a := aud.(type) {
	case string:
		got = []string{a}
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok {
				got = append(got, s)
			}
		}
	}
	for _, g := range got {
		for _, want := range accepted {
			if g == want {
				return true
			}
		}
	}
	return false
}

func decodeSegment(seg string, out any) error {
	raw, err := b64.DecodeString(seg)
	if err != nil {
		return fmt.Errorf("%w: base64", ErrMalformed)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%w: json", ErrMalformed)
	}
	return nil
}

func principal(c map[string]any) (*Principal, error) {
	str := func(k string) string { s, _ := c[k].(string); return s }
	set := func(v any) map[string]bool {
		m := map[string]bool{}
		if a, ok := v.([]any); ok {
			for _, x := range a {
				if s, ok := x.(string); ok {
					m[s] = true
				}
			}
		}
		return m
	}
	first := func(keys ...string) string {
		for _, k := range keys {
			if s := str(k); s != "" {
				return s
			}
		}
		return ""
	}
	p := &Principal{
		Subject:           str("sub"),
		GlobalUserID:      first("global_user_id", "sub"),
		ClientID:          first("azp", "client_id"),
		Username:          str("preferred_username"),
		Email:             str("email"),
		OrganizationID:    first("organization_id", "org_id"),
		Permissions:       set(c["permissions"]),
		ClientRoles:       map[string]map[string]bool{},
		OrganizationRoles: set(c["organization_roles"]),
		Claims:            c,
	}
	if p.Subject == "" {
		return nil, fmt.Errorf("%w: missing sub", ErrMalformed)
	}
	p.EmailVerified, _ = c["email_verified"].(bool)
	if s, ok := c["scope"].(string); ok {
		p.Scopes = map[string]bool{}
		for _, x := range strings.Fields(s) {
			p.Scopes[x] = true
		}
	} else {
		p.Scopes = set(c["scp"])
	}
	if ra, ok := c["realm_access"].(map[string]any); ok {
		p.RealmRoles = set(ra["roles"])
	} else {
		p.RealmRoles = set(c["roles"])
	}
	if res, ok := c["resource_access"].(map[string]any); ok {
		for client, v := range res {
			if m, ok := v.(map[string]any); ok {
				p.ClientRoles[client] = set(m["roles"])
			}
		}
	}
	for r := range set(c["org_roles"]) {
		p.OrganizationRoles[r] = true
	}
	return p, nil
}

// cached hits only while the cache is within its TTL.
func (v *Validator) cached(kid string) (key, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok := v.keys[kid]
	return k, ok && time.Since(v.fetched) < v.cfg.JWKSTTL
}

func (v *Validator) key(ctx context.Context, kid string) (key, error) {
	if k, ok := v.cached(kid); ok {
		return k, nil
	}
	// Single-flight. A known kid with a stale cache doesn't queue behind a refresh that may be
	// hanging on a down IdP: it's served from cache while that refresh runs.
	if !v.refresh.TryLock() {
		v.mu.RLock()
		k, ok := v.keys[kid]
		v.mu.RUnlock()
		if ok {
			return k, nil
		}
		v.refresh.Lock()
	}
	defer v.refresh.Unlock()
	if k, ok := v.cached(kid); ok {
		return k, nil
	}
	v.mu.RLock()
	mayFetch := time.Since(v.lastAttempt) >= v.cfg.MinRefreshInterval
	v.mu.RUnlock()
	if mayFetch {
		keys, err := v.fetch(ctx)
		v.mu.Lock()
		v.lastAttempt = time.Now()
		if err == nil {
			v.keys, v.fetched = keys, time.Now()
		}
		empty := len(v.keys) == 0
		v.mu.Unlock()
		if err != nil && empty {
			return key{}, err
		} // otherwise keep serving cached keys while the IdP is down
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return key{}, ErrUnknownKey
}

func (v *Validator) fetch(ctx context.Context) (map[string]key, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: JWKS status %d", ErrUpstream, resp.StatusCode)
	}
	var set struct{ Keys []jwk }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("%w: JWKS json", ErrUpstream)
	}
	num := func(s string) *big.Int {
		b, err := b64.DecodeString(s)
		if err != nil || len(b) == 0 {
			return nil
		}
		return new(big.Int).SetBytes(b)
	}
	out := map[string]key{}
	for _, j := range set.Keys {
		switch {
		case j.Kid == "":
		case j.Kty == "RSA":
			n, e := num(j.N), num(j.E)
			if n != nil && e != nil && e.IsInt64() {
				out[j.Kid] = key{"RS256", &rsa.PublicKey{N: n, E: int(e.Int64())}}
			}
		case j.Kty == "EC" && j.Crv == "P-256":
			x, y := num(j.X), num(j.Y)
			if x != nil && y != nil && elliptic.P256().IsOnCurve(x, y) {
				out[j.Kid] = key{"ES256", &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}}
			}
		}
	}
	return out, nil
}

type ctxKey struct{}

// MiddlewareOptions customizes Middleware. Zero values use the defaults.
type MiddlewareOptions struct {
	// Extract returns the raw token (default: the Authorization header). E.g. read a cookie.
	Extract func(*http.Request) string
	// OnError writes the response for a rejected request (default: DefaultErrorHandler).
	OnError func(http.ResponseWriter, *http.Request, error)
}

// DefaultErrorHandler: 503 when the IdP is unreachable with no cached keys, 403 for
// ErrForbidden, else 401 with a WWW-Authenticate challenge.
func DefaultErrorHandler(w http.ResponseWriter, _ *http.Request, err error) {
	switch {
	case errors.Is(err, ErrUpstream):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, ErrForbidden):
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		http.Error(w, err.Error(), http.StatusForbidden)
	default:
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, err.Error(), http.StatusUnauthorized)
	}
}

// Middleware rejects requests without a valid access token and stores the Principal in the
// request context (FromContext).
func (v *Validator) Middleware(next http.Handler) http.Handler {
	return v.MiddlewareWith(MiddlewareOptions{})(next)
}

func (v *Validator) MiddlewareWith(o MiddlewareOptions) func(http.Handler) http.Handler {
	if o.Extract == nil {
		o.Extract = func(r *http.Request) string { return r.Header.Get("Authorization") }
	}
	if o.OnError == nil {
		o.OnError = DefaultErrorHandler
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, err := v.Validate(r.Context(), o.Extract(r))
			if err != nil {
				o.OnError(w, r, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
		})
	}
}

// Require wraps a handler (behind Middleware) and answers 403 unless allow(principal) is true.
func Require(allow func(*Principal) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := FromContext(r.Context())
			if p == nil {
				DefaultErrorHandler(w, r, ErrMissing)
				return
			}
			if !allow(p) {
				DefaultErrorHandler(w, r, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole allows callers holding any of the realm (or organization) roles.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return Require(func(p *Principal) bool { return p.HasAnyRole(roles...) })
}

// RequireClientRole allows callers holding any of the roles on that client (resource_access).
func RequireClientRole(client string, roles ...string) func(http.Handler) http.Handler {
	return Require(func(p *Principal) bool {
		for _, r := range roles {
			if p.HasClientRole(client, r) {
				return true
			}
		}
		return false
	})
}

// RequireScope allows callers whose token carries every listed scope.
func RequireScope(scopes ...string) func(http.Handler) http.Handler {
	return Require(func(p *Principal) bool {
		for _, s := range scopes {
			if !p.HasScope(s) {
				return false
			}
		}
		return true
	})
}

// FromContext returns the Principal set by Middleware, or nil.
func FromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}

// retryAfter reports whether a 429/503 is worth one retry, and how long to wait (≤ 2 s).
func retryAfter(resp *http.Response) (time.Duration, bool) {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return 0, false
	}
	secs, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || secs < 0 {
		secs = 1
	}
	if secs > 2 {
		return 0, false // longer than a caller should block; surface the error
	}
	return time.Duration(secs) * time.Second, true
}

// ClientCredentials fetches and caches a client_credentials token for service-to-service calls.
type ClientCredentials struct {
	TokenURL, ClientID, ClientSecret, Scope string
	HTTPClient                              *http.Client

	mu    sync.Mutex
	token string
	until time.Time
}

func NewClientCredentials(issuer, clientID, secret string) *ClientCredentials {
	return &ClientCredentials{
		TokenURL:     strings.TrimRight(issuer, "/") + "/protocol/openid-connect/token",
		ClientID:     clientID,
		ClientSecret: secret,
		HTTPClient:   &http.Client{Timeout: 10 * time.Second},
	}
}

// Token returns a cached token until 30 s before it expires.
func (c *ClientCredentials) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.until) {
		return c.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret}}
	if c.Scope != "" {
		form.Set("scope", c.Scope)
	}
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	var resp *http.Response
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUpstream, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if resp, err = c.HTTPClient.Do(req); err != nil {
			return "", fmt.Errorf("%w: %v", ErrUpstream, err)
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body)
		resp.Body.Close()
		wait, retry := retryAfter(resp)
		if !retry || attempt > 0 {
			break
		}
		select { // overloaded or rate-limited: one retry after Retry-After (max 2 s)
		case <-time.After(wait):
		case <-ctx.Done():
			return "", fmt.Errorf("%w: %v", ErrUpstream, ctx.Err())
		}
	}
	if resp.StatusCode != http.StatusOK || body.AccessToken == "" {
		return "", fmt.Errorf("%w: token endpoint %d %s", ErrUpstream, resp.StatusCode, body.Error)
	}
	ttl := body.ExpiresIn - 30
	if ttl < body.ExpiresIn/2 { // short-lived tokens: still cache for half their life
		ttl = body.ExpiresIn / 2
	}
	c.token, c.until = body.AccessToken, time.Now().Add(time.Duration(ttl)*time.Second)
	return c.token, nil
}
