// An external Rante app on net/http: the page gets an access token from Rante and calls /api/me, which checks it with
// the Rante Apps server SDK. POST /rante/events receives the app's lifecycle events.
//
//	RANTE_CLIENT_ID=<your app's client ID> go run ./examples/nethttp
package main

import (
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	ranteapps "github.com/rante-corporation/rante-apps-sdk-go"
)

//go:embed public
var public embed.FS

// seenEvents remembers the event IDs (jti) already handled, for a while: Rante retries a delivery and can resend an
// event, always with the same ID. A real app keeps them in its database.
type seenEvents struct {
	mu   sync.Mutex
	keep time.Duration
	at   map[string]time.Time
}

// first reports whether an event ID is seen for the first time, and remembers it.
func (s *seenEvents) first(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for seenID, seenAt := range s.at {
		if now.Sub(seenAt) > s.keep {
			delete(s.at, seenID)
		}
	}
	if _, ok := s.at[id]; ok {
		return false
	}
	s.at[id] = now
	return true
}

func (s *seenEvents) forget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.at, id)
}

// handleEvent acts on an event: for example, stop work for the tenant on app.turned_off.
func handleEvent(event *ranteapps.Event) error {
	log.Printf("Event %s #%d for tenant %s: %v", event.Type, event.Sequence, event.TenantID, event.Data)
	return nil
}

func main() {
	clientID := os.Getenv("RANTE_CLIENT_ID")
	if clientID == "" {
		log.Fatal("Set RANTE_CLIENT_ID to your app's Application (client) ID.")
	}
	var tenants []string
	if value := os.Getenv("RANTE_TENANTS"); value != "" {
		for _, t := range strings.Split(value, ",") {
			tenants = append(tenants, strings.TrimSpace(t))
		}
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}

	// One verifier for the whole process: it caches Rante Login's signing keys and is safe for concurrent use.
	verifier, err := ranteapps.NewVerifier(ranteapps.Config{ClientID: clientID, Tenants: tenants})
	if err != nil {
		log.Fatal(err)
	}
	// The same for lifecycle events: it caches Rante's event signing keys.
	events, err := ranteapps.NewEventVerifier(ranteapps.EventConfig{AppID: clientID})
	if err != nil {
		log.Fatal(err)
	}
	seen := &seenEvents{keep: 7 * 24 * time.Hour, at: map[string]time.Time{}}
	page, err := public.ReadFile("public/index.html")
	if err != nil {
		log.Fatal(err)
	}
	index := strings.Replace(string(page), "__RANTE_CLIENT_ID__", verifier.ClientID(), 1)
	static, err := fs.Sub(public, "public")
	if err != nil {
		log.Fatal(err)
	}
	files := http.FileServer(http.FS(static))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		// Only Rante may frame the app; everything else loads from this server.
		w.Header().Set("Content-Security-Policy", ranteapps.FrameAncestors+"; default-src 'self'; object-src 'none'; base-uri 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(index))
	})
	for _, name := range []string{"/app.js", "/style.css", "/rante-sdk.js"} {
		mux.Handle("GET "+name, files)
	}
	mux.Handle("GET /api/me", verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := ranteapps.PrincipalFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"userId":    p.UserID,
			"tenantId":  p.TenantID,
			"name":      p.Name,
			"username":  p.Username,
			"scopes":    p.Scopes,
			"expiresAt": p.ExpiresAt,
		})
	})))
	mux.HandleFunc("POST /rante/events", func(w http.ResponseWriter, r *http.Request) {
		// Read at most 64 KiB (plus one byte, so that a longer body is refused as too large).
		body, err := io.ReadAll(io.LimitReader(r.Body, ranteapps.MaxEventTokenLength+1))
		if err != nil {
			http.Error(w, "The request body could not be read.", http.StatusBadRequest)
			return
		}
		event, err := events.Verify(r.Context(), string(body))
		if err != nil {
			ranteapps.WriteEventError(w, err) // 400 {"err","description"}
			return
		}
		if event.Type == ranteapps.VerifyEventType {
			answer, err := ranteapps.ChallengeResponse(event)
			if err != nil {
				ranteapps.WriteEventError(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		if seen.first(event.ID) { // not a repeat of an event already handled
			if err := handleEvent(event); err != nil {
				seen.forget(event.ID) // Rante delivers it again later
				http.Error(w, "The event could not be handled.", http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		mux.ServeHTTP(w, r)
	})
	log.Printf("External app example on http://localhost:%s", port)
	log.Print("Rante opens external apps from an https address: put this server behind one and register it in manifest.json.")
	log.Fatal(http.ListenAndServe("127.0.0.1:"+port, handler))
}
