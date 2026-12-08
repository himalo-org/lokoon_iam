package lokoonauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const iss = "https://auth.test/realms/lokoon"
const aud = "lokoon-places-api"

var ctx = context.Background()

type signer struct {
	kid, alg string
	rsa      *rsa.PrivateKey
	ec       *ecdsa.PrivateKey
}

func newRSA(t *testing.T, kid string) signer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return signer{kid: kid, alg: "RS256", rsa: k}
}

func newEC(t *testing.T, kid string) signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{kid: kid, alg: "ES256", ec: k}
}

func (s signer) jwk() map[string]string {
	if s.rsa != nil {
		return map[string]string{"kty": "RSA", "kid": s.kid, "n": b64.EncodeToString(s.rsa.N.Bytes()), "e": b64.EncodeToString([]byte{1, 0, 1})}
	}
	return map[string]string{"kty": "EC", "crv": "P-256", "kid": s.kid,
		"x": b64.EncodeToString(s.ec.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(s.ec.Y.FillBytes(make([]byte, 32)))}
}

func enc(v any) string { b, _ := json.Marshal(v); return b64.EncodeToString(b) }

func (s signer) sign(t *testing.T, claims map[string]any) string {
	input := enc(map[string]string{"alg": s.alg, "kid": s.kid, "typ": "JWT"}) + "." + enc(claims)
	d := sha256.Sum256([]byte(input))
	var sig []byte
	if s.rsa != nil {
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, s.rsa, crypto.SHA256, d[:]); err != nil {
			t.Fatal(err)
		}
	} else {
		r, ss, err := ecdsa.Sign(rand.Reader, s.ec, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), ss.FillBytes(make([]byte, 32))...)
	}
	return input + "." + b64.EncodeToString(sig)
}

func claims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": iss, "aud": []string{aud, "account"}, "sub": "u-1", "typ": "Bearer", "azp": "lokoon-places-web",
		"exp": now + 300, "iat": now, "scope": "openid profile places.read",
		"realm_access":    map[string]any{"roles": []string{"user"}},
		"resource_access": map[string]any{"lokoon-places-api": map[string]any{"roles": []string{"places.editor"}}},
		"global_user_id":  "g-1", "org_id": "org-9", "org_roles": []string{"organization.admin"},
	}
}

func with(k string, v any) map[string]any { c := claims(); c[k] = v; return c }

type idp struct {
	mu   sync.Mutex
	keys []map[string]string
	down bool
	slow time.Duration
	srv  *httptest.Server
}

func newIdP(t *testing.T, keys ...signer) *idp {
	i := &idp{}
	for _, k := range keys {
		i.keys = append(i.keys, k.jwk())
	}
	i.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		slow := i.slow
		i.mu.Unlock()
		time.Sleep(slow)
		i.mu.Lock()
		defer i.mu.Unlock()
		if i.down {
			w.WriteHeader(500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": i.keys})
	}))
	t.Cleanup(i.srv.Close)
	return i
}

func validator(i *idp, ttl time.Duration) *Validator {
	cfg := NewConfig(iss, aud)
	cfg.JWKSURL = i.srv.URL
	cfg.JWKSTTL = ttl
	cfg.MinRefreshInterval = 0
	return NewValidator(cfg)
}

func TestValidTokenBuildsPrincipal(t *testing.T) {
	k1, e1 := newRSA(t, "k1"), newEC(t, "e1")
	v := validator(newIdP(t, k1, e1), time.Minute)
	for _, s := range []signer{k1, e1} {
		p, err := v.Validate(ctx, "Bearer "+s.sign(t, claims()))
		if err != nil {
			t.Fatalf("%s: %v", s.alg, err)
		}
		if p.Subject != "u-1" || p.GlobalUserID != "g-1" || p.ClientID != "lokoon-places-web" || p.OrganizationID != "org-9" {
			t.Fatalf("principal fields: %+v", p)
		}
		// A client role must not satisfy a realm-role check (it may belong to another app).
		if !p.HasRole("user") || p.HasRole("places.editor") || !p.HasRole("organization.admin") || p.HasRole("super_admin") {
			t.Fatal("roles")
		}
		if !p.HasClientRole("lokoon-places-api", "places.editor") || p.HasClientRole("lokoon-events-api", "places.editor") {
			t.Fatal("client roles")
		}
		if !p.HasScope("places.read") || p.HasScope("admin") || !p.HasAnyRole("x", "user") {
			t.Fatal("scopes")
		}
	}
}

func TestRejectsBadClaims(t *testing.T) {
	k1 := newRSA(t, "k1")
	v := validator(newIdP(t, k1), time.Minute)
	now := time.Now().Unix()
	cases := []struct {
		c    map[string]any
		want error
	}{
		{with("aud", "lokoon-events-api"), ErrAudience},
		{with("iss", "https://evil.test/realms/lokoon"), ErrIssuer},
		{with("exp", now-120), ErrExpired},
		{with("nbf", now+600), ErrNotYetValid},
		{with("typ", "ID"), ErrTokenType},
		{with("at_hash", "x"), ErrTokenType},
		{with("sub", ""), ErrMalformed},
	}
	for _, c := range cases {
		if _, err := v.Validate(ctx, k1.sign(t, c.c)); !errors.Is(err, c.want) {
			t.Errorf("want %v, got %v", c.want, err)
		}
	}
	if _, err := v.Validate(ctx, k1.sign(t, with("exp", now-10))); err != nil {
		t.Errorf("inside leeway: %v", err)
	}
	if _, err := v.Validate(ctx, " "); !errors.Is(err, ErrMissing) {
		t.Errorf("missing: %v", err)
	}
}

func TestRejectsForgedTokens(t *testing.T) {
	k1 := newRSA(t, "k1")
	v := validator(newIdP(t, k1), time.Minute)
	body := enc(claims())

	// Classic alg confusion: HS256 keyed with the public modulus.
	hsIn := enc(map[string]string{"alg": "HS256", "kid": "k1"}) + "." + body
	m := hmac.New(sha256.New, k1.rsa.N.Bytes())
	m.Write([]byte(hsIn))
	if _, err := v.Validate(ctx, hsIn+"."+b64.EncodeToString(m.Sum(nil))); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("HS256: %v", err)
	}
	if _, err := v.Validate(ctx, enc(map[string]string{"alg": "none", "kid": "k1"})+"."+body+"."); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("none: %v", err)
	}
	// ES256 header against the RSA key's kid.
	if _, err := v.Validate(ctx, newEC(t, "k1").sign(t, claims())); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("alg/key mismatch: %v", err)
	}
	parts := strings.Split(k1.sign(t, claims()), ".")
	tampered := parts[0] + "." + enc(with("realm_access", map[string]any{"roles": []string{"super_admin"}})) + "." + parts[2]
	if _, err := v.Validate(ctx, tampered); !errors.Is(err, ErrSignature) {
		t.Errorf("tampered: %v", err)
	}
	if _, err := v.Validate(ctx, newRSA(t, "k1").sign(t, claims())); !errors.Is(err, ErrSignature) {
		t.Errorf("rogue key: %v", err)
	}
}

func TestRotationAndOutage(t *testing.T) {
	k1, k2 := newRSA(t, "k1"), newRSA(t, "k2")
	i := newIdP(t, k1)
	v := validator(i, time.Minute)
	if _, err := v.Validate(ctx, k1.sign(t, claims())); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(ctx, k2.sign(t, claims())); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown kid: %v", err)
	}
	i.mu.Lock()
	i.keys = append(i.keys, k2.jwk())
	i.mu.Unlock()
	if _, err := v.Validate(ctx, k2.sign(t, claims())); err != nil {
		t.Fatalf("rotated key: %v", err)
	}

	// Expired cache + IdP down: cached keys keep working; an empty cache is an upstream error.
	i2 := newIdP(t, k1)
	v2 := validator(i2, 0)
	if _, err := v2.Validate(ctx, k1.sign(t, claims())); err != nil {
		t.Fatal(err)
	}
	i2.mu.Lock()
	i2.down = true
	i2.mu.Unlock()
	if _, err := v2.Validate(ctx, k1.sign(t, claims())); err != nil {
		t.Fatalf("stale cache during outage: %v", err)
	}
	if _, err := validator(i2, time.Minute).Validate(ctx, k1.sign(t, claims())); !errors.Is(err, ErrUpstream) {
		t.Fatalf("empty cache during outage: %v", err)
	}
}

func TestMiddleware(t *testing.T) {
	k1 := newRSA(t, "k1")
	v := validator(newIdP(t, k1), time.Minute)
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(FromContext(r.Context()).Subject))
	}))
	for _, tc := range []struct {
		auth string
		code int
	}{{"", 401}, {"Bearer junk", 401}, {"Bearer " + k1.sign(t, claims()), 200}, {"bearer " + k1.sign(t, claims()), 200}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", tc.auth)
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Errorf("%q: got %d", tc.auth, rec.Code)
		}
		if tc.code == 200 && rec.Body.String() != "u-1" {
			t.Errorf("principal not in context: %q", rec.Body.String())
		}
	}
}

func TestDiscovery(t *testing.T) {
	var issuer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/x/.well-known/openid-configuration" {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": "https://keys.example/jwks"})
	}))
	defer srv.Close()
	issuer = srv.URL + "/realms/x"
	cfg, err := Discover(ctx, issuer+"/", aud)
	if err != nil || cfg.JWKSURL != "https://keys.example/jwks" || cfg.Issuer != issuer {
		t.Fatalf("discover: %v %+v", err, cfg)
	}
	issuer = "https://evil.example/realms/x" // document claims another issuer
	if _, err := Discover(ctx, srv.URL+"/realms/x", aud); !errors.Is(err, ErrIssuer) {
		t.Fatalf("mismatched issuer accepted: %v", err)
	}
}

func TestCheckHookGuardsAndOptions(t *testing.T) {
	k1 := newRSA(t, "k1")
	i := newIdP(t, k1)
	cfg := NewConfig(iss, aud)
	cfg.JWKSURL = i.srv.URL
	cfg.Check = func(p *Principal) error {
		if p.OrganizationID != "org-9" {
			return errors.New("wrong tenant")
		}
		return nil
	}
	v := NewValidator(cfg)
	if _, err := v.Validate(ctx, k1.sign(t, claims())); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(ctx, k1.sign(t, with("org_id", "org-1"))); !errors.Is(err, ErrRejected) {
		t.Fatalf("check hook ignored: %v", err)
	}

	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	var seen error
	mw := v.MiddlewareWith(MiddlewareOptions{
		Extract: func(r *http.Request) string {
			c, _ := r.Cookie("at")
			if c == nil {
				return ""
			}
			return c.Value
		},
		OnError: func(w http.ResponseWriter, r *http.Request, err error) { seen = err; w.WriteHeader(418) },
	})
	tok := k1.sign(t, claims())
	for _, tc := range []struct {
		name  string
		h     http.Handler
		code  int
		token string
	}{
		{"cookie extractor", mw(ok), 204, tok},
		{"custom error handler", mw(ok), 418, ""},
		{"role ok", mw(RequireRole("user")(ok)), 204, tok},
		{"client role is not a realm role", mw(RequireRole("places.editor")(ok)), 403, tok},
		{"client role ok", mw(RequireClientRole("lokoon-places-api", "places.editor")(ok)), 204, tok},
		{"client role of another app", mw(RequireClientRole("lokoon-events-api", "places.editor")(ok)), 403, tok},
		{"role missing", mw(RequireRole("super_admin")(ok)), 403, tok},
		{"scope ok", mw(RequireScope("places.read")(ok)), 204, tok},
		{"scope missing", mw(RequireScope("places.read", "admin")(ok)), 403, tok},
		{"guard without middleware", RequireRole("user")(ok), 401, tok},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		if tc.token != "" {
			req.AddCookie(&http.Cookie{Name: "at", Value: tc.token})
		}
		tc.h.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Errorf("%s: got %d", tc.name, rec.Code)
		}
	}
	if !errors.Is(seen, ErrMissing) {
		t.Errorf("OnError got %v", seen)
	}
}

func TestStaleKeysServedWhileRefreshHangs(t *testing.T) {
	k1 := newRSA(t, "k1")
	i := newIdP(t, k1)
	v := validator(i, time.Millisecond)
	tok := k1.sign(t, claims())
	if _, err := v.Validate(ctx, tok); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond) // cache now stale
	i.mu.Lock()
	i.slow = time.Second // IdP hangs
	i.mu.Unlock()
	go v.Validate(ctx, tok) // takes the refresh and blocks on the IdP
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if _, err := v.Validate(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("request queued behind a hanging JWKS refresh for %v", d)
	}
}

// go test -bench . -benchmem: validation cost per request with a warm JWKS cache.
func BenchmarkValidate(b *testing.B) {
	t := &testing.T{}
	k1, e1 := newRSA(t, "k1"), newEC(t, "e1")
	i := newIdP(t, k1, e1)
	defer i.srv.Close()
	v := validator(i, time.Hour)
	for _, s := range []signer{k1, e1} {
		tok := "Bearer " + s.sign(t, claims())
		if _, err := v.Validate(ctx, tok); err != nil {
			b.Fatal(err)
		}
		b.Run(s.alg, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if _, err := v.Validate(ctx, tok); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}

func TestClientCredentialsRetriesOverload(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "t1", "expires_in": 20})
	}))
	defer srv.Close()
	cc := &ClientCredentials{TokenURL: srv.URL, ClientID: "c", ClientSecret: "s", HTTPClient: srv.Client()}
	tok, err := cc.Token(ctx)
	if err != nil || tok != "t1" || calls.Load() != 2 {
		t.Fatalf("token %q err %v calls %d", tok, err, calls.Load())
	}
	// expires_in 20 s is cached (for half its life), so no third call.
	if tok, _ = cc.Token(ctx); calls.Load() != 2 {
		t.Fatalf("short-lived token not cached: %d calls", calls.Load())
	}
}
