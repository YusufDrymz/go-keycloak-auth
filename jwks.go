package keycloakauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const fetchTimeout = 15 * time.Second

// jwksCache holds the realm's public keys by kid. On an unknown kid it
// refetches the JWKS (key rotation), but at most once per minRefetch and with
// concurrent requests deduplicated — a flood of bogus tokens cannot turn into
// a fetch storm against Keycloak.
type jwksCache struct {
	url        string
	http       *http.Client
	minRefetch time.Duration

	mu       sync.Mutex
	keys     map[string]any // kid -> *rsa.PublicKey | *ecdsa.PublicKey
	lastTry  time.Time
	fetching chan struct{} // non-nil while a fetch is in flight
}

func newJWKSCache(url string, client *http.Client, minRefetch time.Duration) *jwksCache {
	return &jwksCache{url: url, http: client, minRefetch: minRefetch}
}

// load does the initial fetch. Called from New so misconfiguration fails fast.
func (c *jwksCache) load(ctx context.Context) error {
	keys, err := c.fetch(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.keys = keys
	c.lastTry = time.Now()
	c.mu.Unlock()
	return nil
}

func (c *jwksCache) key(ctx context.Context, kid string) (any, error) {
	c.mu.Lock()
	for {
		if k, ok := c.keys[kid]; ok {
			c.mu.Unlock()
			return k, nil
		}
		if c.fetching != nil {
			// someone else is already fetching: wait and re-check
			ch := c.fetching
			c.mu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			c.mu.Lock()
			if k, ok := c.keys[kid]; ok {
				c.mu.Unlock()
				return k, nil
			}
			// the fetch we waited for did not bring this kid; fall through to
			// the rate limit check, which will normally say ErrUnknownKey
		}
		if time.Since(c.lastTry) < c.minRefetch {
			c.mu.Unlock()
			return nil, ErrUnknownKey
		}
		ch := make(chan struct{})
		c.fetching = ch
		c.lastTry = time.Now()
		c.mu.Unlock()

		keys, err := c.fetch(ctx)

		c.mu.Lock()
		if err == nil {
			c.keys = keys
		}
		c.fetching = nil
		close(ch)
		c.mu.Unlock()

		if err != nil {
			return nil, fmt.Errorf("keycloakauth: refresh jwks: %w", err)
		}
		c.mu.Lock()
		if k, ok := c.keys[kid]; ok {
			c.mu.Unlock()
			return k, nil
		}
		c.mu.Unlock()
		return nil, ErrUnknownKey
	}
}

// fetch runs detached from the caller's cancellation: a rotation refetch
// serves every in-flight request, so one canceled request must not abort it.
func (c *jwksCache) fetch(ctx context.Context) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks endpoint returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return parseJWKS(body)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseJWKS keeps only signature keys of supported types; Keycloak also
// publishes "enc" keys in the same document.
func parseJWKS(data []byte) (map[string]any, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}

	keys := make(map[string]any, len(doc.Keys))
	for _, k := range doc.Keys {
		if (k.Use != "" && k.Use != "sig") || k.Kid == "" {
			continue
		}
		switch k.Kty {
		case "RSA":
			pub, err := rsaKey(k)
			if err != nil {
				return nil, fmt.Errorf("jwk %s: %w", k.Kid, err)
			}
			keys[k.Kid] = pub
		case "EC":
			pub, err := ecKey(k)
			if err != nil {
				return nil, fmt.Errorf("jwk %s: %w", k.Kid, err)
			}
			keys[k.Kid] = pub
		default:
			// OKP etc: skip, jwt validation will reject the alg anyway
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("jwks contains no usable signature keys")
	}
	return keys, nil
}

func rsaKey(k jwk) (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, fmt.Errorf("modulus: %w", err)
	}
	e, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, fmt.Errorf("exponent: %w", err)
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(n),
		E: int(new(big.Int).SetBytes(e).Int64()),
	}, nil
}

func ecKey(k jwk) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported curve %q", k.Crv)
	}
	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("x: %w", err)
	}
	y, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, fmt.Errorf("y: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(x),
		Y:     new(big.Int).SetBytes(y),
	}, nil
}
