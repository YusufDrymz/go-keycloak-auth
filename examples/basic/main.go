// A minimal API protected by a Keycloak realm: /me needs a valid token,
// /admin additionally needs the "admin" realm role.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	keycloakauth "github.com/YusufDrymz/go-keycloak-auth"
)

func main() {
	v, err := keycloakauth.New(context.Background(), keycloakauth.Config{
		BaseURL: os.Getenv("KEYCLOAK_BASE_URL"), // e.g. https://sso.example.com
		Realm:   os.Getenv("KEYCLOAK_REALM"),
	})
	if err != nil {
		log.Fatalf("keycloak verifier: %v", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/me", v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := keycloakauth.FromContext(r.Context())
		fmt.Fprintf(w, "hello %s (roles: %v)\n", claims.PreferredUsername, claims.RealmRoles)
	})))
	mux.Handle("/admin", v.Middleware(
		keycloakauth.RequireRealmRole("admin")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintln(w, "admin area")
		})),
	))

	log.Println("listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
