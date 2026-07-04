package keycloakauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

type contextKey struct{}

// NewContext returns ctx carrying the claims. The middleware calls this;
// exported for tests and custom middlewares.
func NewContext(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, contextKey{}, c)
}

// FromContext returns the claims stored by the middleware.
func FromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(contextKey{}).(*Claims)
	return c, ok
}

// Middleware validates the Authorization bearer token and stores the claims
// in the request context. Failures go through the error handler (default:
// 401 with a WWW-Authenticate header per RFC 6750).
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := bearerToken(r)
		if err != nil {
			v.errorHandler(w, r, err)
			return
		}
		claims, err := v.Verify(r.Context(), raw)
		if err != nil {
			v.errorHandler(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), claims)))
	})
}

// RequireRealmRole rejects with 403 unless the realm role is present. Must
// run inside Middleware.
func RequireRealmRole(role string) func(http.Handler) http.Handler {
	return requireRole(func(c *Claims) bool { return c.HasRealmRole(role) })
}

// RequireClientRole rejects with 403 unless the client role is present. Must
// run inside Middleware.
func RequireClientRole(clientID, role string) func(http.Handler) http.Handler {
	return requireRole(func(c *Claims) bool { return c.HasClientRole(clientID, role) })
}

func requireRole(allowed func(*Claims) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, ok := FromContext(r.Context())
			if !ok {
				// role check without the auth middleware is a wiring bug;
				// fail closed
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			if !allowed(c) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func bearerToken(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", ErrMissingToken
	}
	scheme, token, found := strings.Cut(h, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("%w: authorization header is not a bearer token", ErrMalformedToken)
	}
	return strings.TrimSpace(token), nil
}

func defaultErrorHandler(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrMissingToken) {
		w.Header().Set("WWW-Authenticate", "Bearer")
	} else {
		// no error detail in the header: token contents are attacker-supplied
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}
