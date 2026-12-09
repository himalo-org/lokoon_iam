# lokoonauth (Go)

Validate Lokoon IAM access tokens and fetch service-to-service tokens. Standard library only.
Same rules as the Python, TypeScript and Rust SDKs.

```sh
go get github.com/himalo-org/lokoon_iam/packages/go-auth-sdk@v0.4.2
```

```go
v := lokoonauth.NewValidator(lokoonauth.NewConfig("https://auth.lokoon.com/realms/lokoon", "lokoon-places-api"))
mux.Handle("/api/", v.Middleware(api)) // 401 on a bad token, 503 if the IdP is unreachable with no cached keys

func api(w http.ResponseWriter, r *http.Request) {
	p := lokoonauth.FromContext(r.Context())
	if !p.HasClientRole("lokoon-places-api", "places.editor") { http.Error(w, "forbidden", 403); return }
}

m2m := lokoonauth.NewClientCredentials(issuer, "lokoon-places-api", secret)
token, err := m2m.Token(ctx) // cached until 30 s before expiry; one retry on 429/503 (Retry-After ≤ 2 s)
```

Guards: `RequireRole` (realm or organization roles; a role on some other app's client never counts),
`RequireClientRole(client, roles...)`, `RequireScope`, `Require(func(*Principal) bool)`. Custom acceptance
rules: `Config.Check`. Tokens from cookies / own error format: `MiddlewareWith{Extract, OnError}`.

Enforced: RS256/ES256 only (`none`/HS* rejected, algorithm must match the key), `iss`, `aud`,
`exp`/`nbf` (30 s leeway), access tokens only (ID tokens rejected). JWKS cached 5 min, refetched on
an unknown `kid` (at most every 10 s); cached keys keep working while the IdP is down.

Tests: `go test -race ./...`. Live: `LOKOON_AUTH_ISSUER=http://localhost:8005/realms/lokoon go test -run Live ./...`.
