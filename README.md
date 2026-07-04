# go-keycloak-auth

Keycloak JWT validation and `net/http` middleware for Go. Knows the Keycloak
claim layout (realm and client roles), handles JWKS key rotation safely, and
nothing else — it protects APIs, it does not manage Keycloak.

[![Go Reference](https://pkg.go.dev/badge/github.com/YusufDrymz/go-keycloak-auth.svg)](https://pkg.go.dev/github.com/YusufDrymz/go-keycloak-auth)
[![CI](https://github.com/YusufDrymz/go-keycloak-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/YusufDrymz/go-keycloak-auth/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why

`gocloak` is a full admin-API client; `coreos/go-oidc` is generic OIDC that
knows nothing about `realm_access` / `resource_access`. The common production
need sits in between: *"validate the realm's tokens in front of my API and
give me the roles"*. That's the whole scope of this package.

- Signature (RS/ES only — `none` and HS* are rejected), issuer, expiry/nbf
  with leeway, optional audience.
- Rejects tokens whose `typ` is not `Bearer`, so a valid-signature ID token
  can't pass API auth.
- JWKS rotation: an unknown `kid` triggers a refetch, rate-limited and
  deduplicated (singleflight) — a flood of bogus tokens can't hammer Keycloak.
- Typed errors matched with `errors.Is`.

## Install

```bash
go get github.com/YusufDrymz/go-keycloak-auth
```

## Usage

```go
v, err := keycloakauth.New(ctx, keycloakauth.Config{
    BaseURL: "https://sso.example.com", // legacy (<17) installs: include /auth
    Realm:   "my-realm",
})
if err != nil {
    log.Fatal(err) // wrong URL/realm fails here, not on the first request
}

mux.Handle("/me", v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    claims, _ := keycloakauth.FromContext(r.Context())
    fmt.Fprintf(w, "hello %s", claims.PreferredUsername)
})))

mux.Handle("/admin", v.Middleware(
    keycloakauth.RequireRealmRole("admin")(adminHandler),
))
```

Client roles work the same way: `keycloakauth.RequireClientRole("my-api", "reader")`,
or check by hand with `claims.HasClientRole("my-api", "reader")`.

Outside HTTP (queue consumers, gRPC interceptors), call `Verify` directly:

```go
claims, err := v.Verify(ctx, rawToken)
switch {
case errors.Is(err, keycloakauth.ErrTokenExpired):
case errors.Is(err, keycloakauth.ErrUnknownKey):
case errors.Is(err, keycloakauth.ErrWrongIssuer):
}
```

### Options

| Option | Default | |
|---|---|---|
| `WithAudience(aud)` | off | require `aud`; Keycloak only sets it with an audience mapper |
| `WithLeeway(d)` | 30s | clock-skew tolerance for exp/nbf |
| `WithIssuer(iss)` | derived | expected `iss` when the public URL differs from `BaseURL` |
| `WithRefetchInterval(d)` | 1m | min interval between unknown-kid JWKS refetches |
| `WithHTTPClient(c)` | 10s timeout | client used for JWKS fetches |
| `WithErrorHandler(f)` | 401 + `WWW-Authenticate` | custom middleware error response |

## Notes

- The only dependency is `golang-jwt/jwt/v5` — signature verification is not
  something to hand-roll; JWKS handling, caching and the middleware are
  standard library.
- One `Verifier` per realm; construct once, share freely (concurrency-safe).
- Token *issuance* (client credentials, refresh) is out of scope for v0.1.

## Testing your integration

`New` and `Verify` run against any HTTP server, so a fake Keycloak is an
`httptest.Server` serving a JWKS document — sign test tokens with an RSA key
generated in the test. See `verifier_test.go` for a ready-made pattern.

<details>
<summary>🇹🇷 Türkçe</summary>

Keycloak realm'inin token'larını doğrulayan ve `net/http` handler'larını
koruyan küçük paket. Realm/client rollerini (`realm_access`,
`resource_access`) tanır; JWKS key rotation'ı rate-limit + singleflight ile
güvenli yönetir (bozuk token seliyle Keycloak'a fetch fırtınası yaratılamaz).

**Kurulum:** `go get github.com/YusufDrymz/go-keycloak-auth`

```go
v, _ := keycloakauth.New(ctx, keycloakauth.Config{
    BaseURL: "https://sso.example.com", Realm: "my-realm",
})
mux.Handle("/admin", v.Middleware(keycloakauth.RequireRealmRole("admin")(handler)))
```

Hatalar typed: `ErrTokenExpired`, `ErrInvalidSignature`, `ErrWrongIssuer`,
`ErrUnknownKey`... (`errors.Is`). `alg=none` ve HS* reddedilir; `typ=Bearer`
olmayan (ID/refresh) token'lar imzası geçerli olsa da geçemez. Token üretme /
admin API kapsam dışıdır — bu paket sadece API korur.

</details>

## License

MIT — see [LICENSE](LICENSE).
