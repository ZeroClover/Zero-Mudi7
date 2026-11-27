package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"zero-mudi7/dashboard/internal/auth"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/web"
)

// Handlers configures all API route registrars mounted onto the HTTP server.
type Handlers struct {
	Auth                  *auth.Manager
	Broker                *events.Broker
	WebhookHandler        http.HandlerFunc
	InboundWebhookHandler http.HandlerFunc
	RegisterAPI           func(apiMux *http.ServeMux)
}

// New constructs the root HTTP handler serving /healthz, /api/*, and the embedded SPA.
func New(h Handlers) (http.Handler, error) {
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	if h.Auth != nil {
		root.HandleFunc("GET /api/auth/status", h.Auth.HandleStatus)
		root.HandleFunc("POST /api/auth/login", h.Auth.HandleLogin)
		root.HandleFunc("POST /api/auth/logout", h.Auth.HandleLogout)
	}

	if h.WebhookHandler != nil {
		root.HandleFunc("POST /api/webhooks/router/sms", h.WebhookHandler)
	}
	if h.InboundWebhookHandler != nil {
		root.HandleFunc("/api/webhooks/inbound/{rule_id}", h.InboundWebhookHandler)
	}

	protectedMux := http.NewServeMux()
	if h.Auth != nil {
		protectedMux.HandleFunc("PUT /api/auth/password", h.Auth.HandleChangePassword)
	}
	if h.Broker != nil {
		protectedMux.Handle("GET /api/events", h.Broker)
	}
	if h.RegisterAPI != nil {
		h.RegisterAPI(protectedMux)
	}

	if h.Auth != nil {
		root.Handle("/api/", h.Auth.Middleware(protectedMux))
	} else {
		root.Handle("/api/", protectedMux)
	}

	distFS, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return nil, err
	}
	root.Handle("/", spaHandler(distFS))

	return root, nil
}

func spaHandler(distFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(distFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		cleaned := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if cleaned == "" || cleaned == "." {
			cleaned = "index.html"
		}
		if info, err := fs.Stat(distFS, cleaned); err == nil && !info.IsDir() {
			fileServer.ServeHTTP(w, r)
			return
		}
		// SPA fallback to index.html
		indexBytes, err := fs.ReadFile(distFS, "index.html")
		if err != nil {
			http.Error(w, "frontend unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}
