package keycloakauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKeycloak serves a realm JWKS endpoint whose keys can be swapped to
// simulate rotation, and counts fetches.
type fakeKeycloak struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	jwks    []byte
	fetches atomic.Int64
}

func newFakeKeycloak(t *testing.T, realm string) *fakeKeycloak {
	f := &fakeKeycloak{t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+realm+"/protocol/openid-connect/certs", func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(f.jwks)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeKeycloak) setKeys(keys ...map[string]string) {
	doc := map[string]any{"keys": keys}
	data, err := json.Marshal(doc)
	require.NoError(f.t, err)
	f.mu.Lock()
	f.jwks = data
	f.mu.Unlock()
}

func rsaJWK(kid string, pub *rsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func ecJWK(kid string, pub *ecdsa.PublicKey) map[string]string {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	return map[string]string{
		"kty": "EC", "kid": kid, "use": "sig", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, byteLen))),
		"y": base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, byteLen))),
	}
}

type tokenOverrides map[string]any

func signToken(t *testing.T, key *rsa.PrivateKey, kid, issuer string, over tokenOverrides) string {
	t.Helper()
	now := time.Now()
	claims := jwt.MapClaims{
		"iss":                issuer,
		"sub":                "user-1",
		"typ":                "Bearer",
		"exp":                now.Add(5 * time.Minute).Unix(),
		"iat":                now.Unix(),
		"email":              "user@example.com",
		"preferred_username": "user1",
		"realm_access":       map[string]any{"roles": []string{"user", "admin"}},
		"resource_access": map[string]any{
			"my-api": map[string]any{"roles": []string{"reader"}},
		},
	}
	for k, v := range over {
		if v == nil {
			delete(claims, k)
			continue
		}
		claims[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(key)
	require.NoError(t, err)
	return signed
}

func testSetup(t *testing.T, opts ...Option) (*Verifier, *fakeKeycloak, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fk := newFakeKeycloak(t, "demo")
	fk.setKeys(rsaJWK("key-1", &key.PublicKey))

	v, err := New(context.Background(), Config{BaseURL: fk.srv.URL, Realm: "demo"}, opts...)
	require.NoError(t, err)
	return v, fk, key
}

func TestVerifyValidToken(t *testing.T) {
	v, fk, key := testSetup(t)
	issuer := fk.srv.URL + "/realms/demo"

	claims, err := v.Verify(context.Background(), signToken(t, key, "key-1", issuer, nil))
	require.NoError(t, err)
	assert.Equal(t, "user-1", claims.Subject)
	assert.Equal(t, "user@example.com", claims.Email)
	assert.Equal(t, "user1", claims.PreferredUsername)
	assert.Equal(t, []string{"user", "admin"}, claims.RealmRoles)
	assert.True(t, claims.HasRealmRole("admin"))
	assert.Equal(t, []string{"reader"}, claims.ClientRoles("my-api"))
	assert.True(t, claims.HasClientRole("my-api", "reader"))
	assert.False(t, claims.HasClientRole("other-api", "reader"))
	assert.WithinDuration(t, time.Now().Add(5*time.Minute), claims.Expiry, 5*time.Second)
}

func TestVerifyRejections(t *testing.T) {
	v, fk, key := testSetup(t, WithAudience("my-api"))
	issuer := fk.srv.URL + "/realms/demo"
	now := time.Now()

	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	base := tokenOverrides{"aud": "my-api"}
	withBase := func(over tokenOverrides) tokenOverrides {
		merged := tokenOverrides{}
		for k, val := range base {
			merged[k] = val
		}
		for k, val := range over {
			merged[k] = val
		}
		return merged
	}

	tests := []struct {
		name     string
		token    string
		sentinel error
	}{
		{"expired", signToken(t, key, "key-1", issuer, withBase(tokenOverrides{"exp": now.Add(-2 * time.Minute).Unix()})), ErrTokenExpired},
		{"not yet valid", signToken(t, key, "key-1", issuer, withBase(tokenOverrides{"nbf": now.Add(2 * time.Minute).Unix()})), ErrTokenNotYetValid},
		{"wrong issuer", signToken(t, key, "key-1", "https://evil.example.com/realms/demo", base), ErrWrongIssuer},
		{"wrong audience", signToken(t, key, "key-1", issuer, tokenOverrides{"aud": "other-api"}), ErrWrongAudience},
		{"missing audience", signToken(t, key, "key-1", issuer, nil), ErrWrongAudience},
		{"tampered signature", signToken(t, otherKey, "key-1", issuer, base), ErrInvalidSignature},
		{"garbage", "not.a.token", ErrMalformedToken},
		{"unknown kid", signToken(t, otherKey, "key-999", issuer, base), ErrUnknownKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tt.token)
			require.Error(t, err)
			assert.ErrorIs(t, err, tt.sentinel)
		})
	}
}

func TestVerifyRejectsSymmetricAndNoneAlg(t *testing.T) {
	v, fk, _ := testSetup(t)
	issuer := fk.srv.URL + "/realms/demo"

	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": issuer, "exp": time.Now().Add(time.Hour).Unix(),
	})
	hs.Header["kid"] = "key-1"
	hsToken, err := hs.SignedString([]byte("secret"))
	require.NoError(t, err)

	none := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"iss": issuer, "exp": time.Now().Add(time.Hour).Unix(),
	})
	noneToken, err := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)

	for name, token := range map[string]string{"HS256": hsToken, "none": noneToken} {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), token)
			assert.ErrorIs(t, err, ErrInvalidSignature)
		})
	}
}

func TestVerifyRejectsNonBearerTyp(t *testing.T) {
	v, fk, key := testSetup(t)
	issuer := fk.srv.URL + "/realms/demo"

	_, err := v.Verify(context.Background(), signToken(t, key, "key-1", issuer, tokenOverrides{"typ": "ID"}))
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrMalformedToken)
	assert.ErrorContains(t, err, `"ID"`)
}

func TestKeyRotation(t *testing.T) {
	v, fk, _ := testSetup(t, WithRefetchInterval(0))
	issuer := fk.srv.URL + "/realms/demo"

	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fk.setKeys(rsaJWK("key-2", &newKey.PublicKey)) // rotation: old key gone

	claims, err := v.Verify(context.Background(), signToken(t, newKey, "key-2", issuer, nil))
	require.NoError(t, err)
	assert.Equal(t, "user-1", claims.Subject)
	assert.Equal(t, int64(2), fk.fetches.Load(), "initial load + one rotation refetch")
}

func TestUnknownKidRefetchIsRateLimited(t *testing.T) {
	v, fk, key := testSetup(t, WithRefetchInterval(time.Hour))
	issuer := fk.srv.URL + "/realms/demo"

	// initial load just happened, so an unknown kid must NOT trigger a fetch
	_, err := v.Verify(context.Background(), signToken(t, key, "key-999", issuer, nil))
	assert.ErrorIs(t, err, ErrUnknownKey)
	assert.Equal(t, int64(1), fk.fetches.Load(), "refetch within the interval must be suppressed")
}

func TestConcurrentUnknownKidSingleFetch(t *testing.T) {
	v, fk, _ := testSetup(t, WithRefetchInterval(0))
	issuer := fk.srv.URL + "/realms/demo"

	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fk.setKeys(rsaJWK("key-2", &newKey.PublicKey))
	token := signToken(t, newKey, "key-2", issuer, nil)

	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = v.Verify(context.Background(), token)
		}()
	}
	wg.Wait()

	for i, err := range errs {
		assert.NoError(t, err, "goroutine %d", i)
	}
	// singleflight: 20 concurrent verifies of an unknown kid collapse into
	// very few fetches (1 in practice, tolerate a benign race)
	assert.LessOrEqual(t, fk.fetches.Load(), int64(3))
}

func TestNewFailsFast(t *testing.T) {
	t.Run("missing config", func(t *testing.T) {
		_, err := New(context.Background(), Config{})
		assert.Error(t, err)
	})
	t.Run("unreachable server", func(t *testing.T) {
		srv := httptest.NewServer(nil)
		srv.Close()
		_, err := New(context.Background(), Config{BaseURL: srv.URL, Realm: "demo"})
		assert.Error(t, err)
	})
	t.Run("wrong realm 404", func(t *testing.T) {
		fk := newFakeKeycloak(t, "demo")
		fk.setKeys(map[string]string{"kty": "RSA", "kid": "x", "n": "AQAB", "e": "AQAB"})
		_, err := New(context.Background(), Config{BaseURL: fk.srv.URL, Realm: "other"})
		assert.ErrorContains(t, err, "404")
	})
}

func TestWithIssuerOverride(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fk := newFakeKeycloak(t, "demo")
	fk.setKeys(rsaJWK("key-1", &key.PublicKey))

	publicIssuer := "https://sso.example.com/realms/demo"
	v, err := New(context.Background(), Config{BaseURL: fk.srv.URL, Realm: "demo"}, WithIssuer(publicIssuer))
	require.NoError(t, err, "jwks must still load from BaseURL")

	_, err = v.Verify(context.Background(), signToken(t, key, "key-1", publicIssuer, nil))
	assert.NoError(t, err)

	_, err = v.Verify(context.Background(), signToken(t, key, "key-1", fk.srv.URL+"/realms/demo", nil))
	assert.ErrorIs(t, err, ErrWrongIssuer)
}

func TestParseJWKSFiltersKeys(t *testing.T) {
	rsaK, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecK, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	encKey := rsaJWK("enc-key", &rsaK.PublicKey)
	encKey["use"] = "enc"
	doc, err := json.Marshal(map[string]any{"keys": []map[string]string{
		rsaJWK("rsa-key", &rsaK.PublicKey),
		ecJWK("ec-key", &ecK.PublicKey),
		encKey,
		{"kty": "OKP", "kid": "okp-key", "use": "sig"},
	}})
	require.NoError(t, err)

	keys, err := parseJWKS(doc)
	require.NoError(t, err)
	assert.Len(t, keys, 2)
	assert.Contains(t, keys, "rsa-key")
	assert.Contains(t, keys, "ec-key")
	assert.NotContains(t, keys, "enc-key")
	assert.NotContains(t, keys, "okp-key")

	_, err = parseJWKS([]byte(`{"keys":[]}`))
	assert.ErrorContains(t, err, "no usable signature keys")

	_, err = parseJWKS([]byte(`{broken`))
	assert.Error(t, err)
}
