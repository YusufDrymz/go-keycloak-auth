package keycloakauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	defaultTimeout    = 10 * time.Second
	defaultLeeway     = 30 * time.Second
	defaultMinRefetch = time.Minute
)

// Keycloak signs with asymmetric keys only; anything else (none, HS*) is
// rejected before signature verification.
var validMethods = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}

// Config identifies the Keycloak realm to trust.
type Config struct {
	// BaseURL is the Keycloak root, e.g. "https://sso.example.com".
	// Legacy (<17) installations include the /auth prefix.
	BaseURL string
	Realm   string
}

// Verifier validates tokens issued by one Keycloak realm. It is safe for
// concurrent use; construct once and share.
type Verifier struct {
	issuer       string
	audience     string
	leeway       time.Duration
	minRefetch   time.Duration
	http         *http.Client
	errorHandler func(http.ResponseWriter, *http.Request, error)

	jwks   *jwksCache
	parser *jwt.Parser
}

// New builds a Verifier and eagerly loads the realm's JWKS, so a wrong
// BaseURL or realm fails here instead of on the first request.
func New(ctx context.Context, cfg Config, opts ...Option) (*Verifier, error) {
	if cfg.BaseURL == "" || cfg.Realm == "" {
		return nil, fmt.Errorf("keycloakauth: BaseURL and Realm are required")
	}
	if _, err := url.Parse(cfg.BaseURL); err != nil {
		return nil, fmt.Errorf("keycloakauth: invalid BaseURL: %w", err)
	}

	// JWKS is always fetched over BaseURL; WithIssuer only changes the
	// expected iss claim (public URL vs the URL the service reaches).
	realmURL := strings.TrimRight(cfg.BaseURL, "/") + "/realms/" + cfg.Realm

	v := &Verifier{
		issuer:       realmURL,
		leeway:       defaultLeeway,
		minRefetch:   defaultMinRefetch,
		http:         &http.Client{Timeout: defaultTimeout},
		errorHandler: defaultErrorHandler,
	}
	for _, o := range opts {
		o(v)
	}

	parserOpts := []jwt.ParserOption{
		jwt.WithValidMethods(validMethods),
		jwt.WithLeeway(v.leeway),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(v.issuer),
	}
	if v.audience != "" {
		parserOpts = append(parserOpts, jwt.WithAudience(v.audience))
	}
	v.parser = jwt.NewParser(parserOpts...)

	v.jwks = newJWKSCache(realmURL+"/protocol/openid-connect/certs", v.http, v.minRefetch)
	if err := v.jwks.load(ctx); err != nil {
		return nil, fmt.Errorf("keycloakauth: load jwks: %w", err)
	}
	return v, nil
}

// Verify checks signature, issuer, expiry/nbf (with leeway) and — when
// configured — audience, then returns the mapped claims.
func (v *Verifier) Verify(ctx context.Context, rawToken string) (*Claims, error) {
	claims := jwt.MapClaims{}
	_, err := v.parser.ParseWithClaims(rawToken, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, ErrUnknownKey
		}
		return v.jwks.key(ctx, kid)
	})
	if err != nil {
		return nil, mapJWTError(err)
	}

	// Keycloak access tokens carry typ=Bearer; an ID or refresh token must
	// not pass API auth even though its signature is valid.
	if typ, ok := claims["typ"].(string); ok && typ != "Bearer" {
		return nil, fmt.Errorf("%w: token typ is %q, want Bearer", ErrMalformedToken, typ)
	}
	return newClaims(claims), nil
}

func mapJWTError(err error) error {
	switch {
	case errors.Is(err, ErrUnknownKey) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, jwt.ErrTokenExpired):
		return fmt.Errorf("%w: %v", ErrTokenExpired, err)
	case errors.Is(err, jwt.ErrTokenNotValidYet), errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
		return fmt.Errorf("%w: %v", ErrTokenNotYetValid, err)
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return fmt.Errorf("%w: %v", ErrWrongIssuer, err)
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return fmt.Errorf("%w: %v", ErrWrongAudience, err)
	case errors.Is(err, jwt.ErrTokenRequiredClaimMissing):
		// with WithAudience the missing claim is aud; exp is the only other
		// required claim and Keycloak always sets it
		if strings.Contains(err.Error(), "aud") {
			return fmt.Errorf("%w: %v", ErrWrongAudience, err)
		}
		return fmt.Errorf("%w: %v", ErrMalformedToken, err)
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	case errors.Is(err, jwt.ErrTokenMalformed):
		return fmt.Errorf("%w: %v", ErrMalformedToken, err)
	default:
		return fmt.Errorf("keycloakauth: invalid token: %w", err)
	}
}
