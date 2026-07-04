package keycloakauth

import "errors"

// Sentinel errors for matching with errors.Is. Verify wraps them with detail,
// the middleware maps them to HTTP responses.
var (
	ErrMissingToken     = errors.New("keycloakauth: missing bearer token")
	ErrMalformedToken   = errors.New("keycloakauth: malformed token")
	ErrInvalidSignature = errors.New("keycloakauth: invalid signature")
	ErrTokenExpired     = errors.New("keycloakauth: token expired")
	ErrTokenNotYetValid = errors.New("keycloakauth: token not valid yet")
	ErrWrongIssuer      = errors.New("keycloakauth: wrong issuer")
	ErrWrongAudience    = errors.New("keycloakauth: wrong audience")
	ErrUnknownKey       = errors.New("keycloakauth: token signed with unknown key")
)
