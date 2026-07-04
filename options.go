package keycloakauth

import (
	"net/http"
	"strings"
	"time"
)

// Option configures a Verifier.
type Option func(*Verifier)

// WithHTTPClient injects a custom *http.Client for JWKS fetches.
func WithHTTPClient(h *http.Client) Option {
	return func(v *Verifier) {
		if h != nil {
			v.http = h
		}
	}
}

// WithLeeway sets the clock-skew tolerance for exp/nbf/iat (default 30s).
func WithLeeway(d time.Duration) Option {
	return func(v *Verifier) {
		if d >= 0 {
			v.leeway = d
		}
	}
}

// WithAudience additionally requires the token's aud to contain the value.
// Off by default because Keycloak does not put the client in aud unless an
// audience mapper is configured on the client scope.
func WithAudience(aud string) Option {
	return func(v *Verifier) { v.audience = aud }
}

// WithIssuer overrides the expected iss claim, for setups where the public
// issuer URL differs from the URL the service uses to reach Keycloak.
func WithIssuer(iss string) Option {
	return func(v *Verifier) { v.issuer = strings.TrimRight(iss, "/") }
}

// WithRefetchInterval sets the minimum time between JWKS refetches triggered
// by unknown kids (default 1m). Zero disables the rate limit; concurrent
// refetches are still deduplicated.
func WithRefetchInterval(d time.Duration) Option {
	return func(v *Verifier) {
		if d >= 0 {
			v.minRefetch = d
		}
	}
}

// WithErrorHandler replaces the middleware's 401 response writer.
func WithErrorHandler(f func(http.ResponseWriter, *http.Request, error)) Option {
	return func(v *Verifier) {
		if f != nil {
			v.errorHandler = f
		}
	}
}
