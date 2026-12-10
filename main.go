// cf-access-verifier is a Traefik forwardAuth target that independently
// validates Cloudflare Access JWTs at the origin. It exists because
// Cloudflare Access enforcement normally happens only at Cloudflare's edge
// and inside cloudflared -- any request that reaches the origin by another
// path (e.g. directly hitting a LoadBalancer IP with a Cloudflare-range
// source address) never passes through either of those checks. This
// service closes that gap by requiring a valid, signed Cf-Access-Jwt-Assertion
// on every request Traefik forwards to it, regardless of how the request
// arrived.
//
// Traefik's forwardAuth middleware calls this service's configured address
// (including a query string encoding which Access application's audience
// tag to expect) with the original request's headers attached, and only
// forwards the real request onward if this service responds 2xx.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

func main() {
	teamDomain := os.Getenv("TEAM_DOMAIN")
	if teamDomain == "" {
		log.Fatal("TEAM_DOMAIN must be set, e.g. https://satsio-org.cloudflareaccess.com")
	}

	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = ":8080"
	}

	ctx := context.Background()
	keySet := oidc.NewRemoteKeySet(ctx, teamDomain+"/cdn-cgi/access/certs")

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/verify", func(w http.ResponseWriter, r *http.Request) {
		aud := r.URL.Query().Get("aud")
		if aud == "" {
			log.Printf("rejected: middleware misconfigured, no aud query param")
			http.Error(w, "server misconfigured", http.StatusInternalServerError)
			return
		}

		token := r.Header.Get("Cf-Access-Jwt-Assertion")
		if token == "" {
			log.Printf("rejected aud=%s: missing Cf-Access-Jwt-Assertion header", aud)
			http.Error(w, "missing Cloudflare Access token", http.StatusUnauthorized)
			return
		}

		verifier := oidc.NewVerifier(teamDomain, keySet, &oidc.Config{ClientID: aud})

		verifyCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()

		idToken, err := verifier.Verify(verifyCtx, token)
		if err != nil {
			log.Printf("rejected aud=%s: token verification failed: %v", aud, err)
			http.Error(w, "invalid Cloudflare Access token", http.StatusUnauthorized)
			return
		}

		var claims struct {
			Email string `json:"email"`
		}
		if err := idToken.Claims(&claims); err == nil && claims.Email != "" {
			w.Header().Set("X-Forwarded-User", claims.Email)
		}
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("cf-access-verifier listening on %s (team domain %s)", listenAddr, teamDomain)
	log.Fatal(srv.ListenAndServe())
}
