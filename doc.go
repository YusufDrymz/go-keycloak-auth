// Package keycloakauth validates Keycloak-issued JWTs and protects net/http
// handlers. It knows the Keycloak claim layout (realm_access, resource_access)
// and handles JWKS key rotation with rate-limited, deduplicated refetches.
//
// It deliberately does NOT obtain or refresh tokens and is not an admin API
// client — it is the small piece you need to put a Keycloak realm in front of
// an HTTP API, nothing more.
package keycloakauth
