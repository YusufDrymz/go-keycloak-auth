package keycloakauth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func protectedHandler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := FromContext(r.Context())
		require.True(t, ok, "claims must be in context inside the middleware")
		fmt.Fprint(w, claims.Subject)
	})
}

func doRequest(handler http.Handler, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestMiddleware(t *testing.T) {
	v, fk, key := testSetup(t)
	issuer := fk.srv.URL + "/realms/demo"
	handler := v.Middleware(protectedHandler(t))
	token := signToken(t, key, "key-1", issuer, nil)

	t.Run("valid token", func(t *testing.T) {
		rec := doRequest(handler, "Bearer "+token)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "user-1", rec.Body.String())
	})

	t.Run("case-insensitive scheme", func(t *testing.T) {
		rec := doRequest(handler, "bearer "+token)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("missing header", func(t *testing.T) {
		rec := doRequest(handler, "")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "Bearer", rec.Header().Get("WWW-Authenticate"))
	})

	t.Run("wrong scheme", func(t *testing.T) {
		rec := doRequest(handler, "Basic dXNlcjpwYXNz")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("invalid token", func(t *testing.T) {
		rec := doRequest(handler, "Bearer garbage")
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, `Bearer error="invalid_token"`, rec.Header().Get("WWW-Authenticate"))
	})
}

func TestMiddlewareCustomErrorHandler(t *testing.T) {
	var gotErr error
	v, _, _ := testSetup(t, WithErrorHandler(func(w http.ResponseWriter, r *http.Request, err error) {
		gotErr = err
		w.WriteHeader(http.StatusTeapot)
	}))
	handler := v.Middleware(protectedHandler(t))

	rec := doRequest(handler, "")
	assert.Equal(t, http.StatusTeapot, rec.Code)
	assert.ErrorIs(t, gotErr, ErrMissingToken)
}

func TestRequireRealmRole(t *testing.T) {
	v, fk, key := testSetup(t)
	issuer := fk.srv.URL + "/realms/demo"
	handler := v.Middleware(RequireRealmRole("admin")(protectedHandler(t)))

	t.Run("has role", func(t *testing.T) {
		rec := doRequest(handler, "Bearer "+signToken(t, key, "key-1", issuer, nil))
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("missing role", func(t *testing.T) {
		token := signToken(t, key, "key-1", issuer, tokenOverrides{
			"realm_access": map[string]any{"roles": []string{"user"}},
		})
		rec := doRequest(handler, "Bearer "+token)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("no realm_access claim", func(t *testing.T) {
		token := signToken(t, key, "key-1", issuer, tokenOverrides{"realm_access": nil})
		rec := doRequest(handler, "Bearer "+token)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})
}

func TestRequireClientRole(t *testing.T) {
	v, fk, key := testSetup(t)
	issuer := fk.srv.URL + "/realms/demo"
	handler := v.Middleware(RequireClientRole("my-api", "reader")(protectedHandler(t)))

	t.Run("has role", func(t *testing.T) {
		rec := doRequest(handler, "Bearer "+signToken(t, key, "key-1", issuer, nil))
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("wrong client", func(t *testing.T) {
		token := signToken(t, key, "key-1", issuer, tokenOverrides{
			"resource_access": map[string]any{"other-api": map[string]any{"roles": []string{"reader"}}},
		})
		rec := doRequest(handler, "Bearer "+token)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})
}

func TestRequireRoleWithoutMiddlewareFailsClosed(t *testing.T) {
	handler := RequireRealmRole("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler must not run without auth middleware")
	}))
	rec := doRequest(handler, "")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestFromContextMissing(t *testing.T) {
	_, ok := FromContext(context.Background())
	assert.False(t, ok)
}
