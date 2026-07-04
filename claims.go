package keycloakauth

import (
	"slices"
	"time"
)

// Claims is the validated token content. Raw holds every claim as decoded
// JSON for anything not mapped to a field.
type Claims struct {
	Subject           string
	Email             string
	PreferredUsername string
	RealmRoles        []string
	Expiry            time.Time
	Raw               map[string]any
}

// HasRealmRole reports whether the realm role is present.
func (c *Claims) HasRealmRole(role string) bool {
	return slices.Contains(c.RealmRoles, role)
}

// ClientRoles returns the roles granted for one client (resource_access).
func (c *Claims) ClientRoles(clientID string) []string {
	ra, _ := c.Raw["resource_access"].(map[string]any)
	client, _ := ra[clientID].(map[string]any)
	return toStrings(client["roles"])
}

// HasClientRole reports whether the client role is present.
func (c *Claims) HasClientRole(clientID, role string) bool {
	return slices.Contains(c.ClientRoles(clientID), role)
}

func newClaims(raw map[string]any) *Claims {
	c := &Claims{Raw: raw}
	c.Subject, _ = raw["sub"].(string)
	c.Email, _ = raw["email"].(string)
	c.PreferredUsername, _ = raw["preferred_username"].(string)
	if exp, ok := raw["exp"].(float64); ok {
		c.Expiry = time.Unix(int64(exp), 0)
	}
	realmAccess, _ := raw["realm_access"].(map[string]any)
	c.RealmRoles = toStrings(realmAccess["roles"])
	return c
}

func toStrings(v any) []string {
	items, _ := v.([]any)
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
