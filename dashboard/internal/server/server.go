package server

import (
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"sync"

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

	return gzipMiddleware(root), nil
}

var gzipPool = sync.Pool{
	New: func() any {
		gw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return gw
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	wroteHeader bool
	compressing bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	ct := g.Header().Get("Content-Type")
	if code == http.StatusNoContent || code == http.StatusNotModified ||
		strings.HasPrefix(ct, "text/event-stream") ||
		g.Header().Get("Content-Encoding") != "" {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.compressing = true
	g.Header().Del("Content-Length")
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Add("Vary", "Accept-Encoding")
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(p))
		}
		g.WriteHeader(http.StatusOK)
	}
	if !g.compressing {
		return g.ResponseWriter.Write(p)
	}
	if g.gw == nil {
		g.gw = gzipPool.Get().(*gzip.Writer)
		g.gw.Reset(g.ResponseWriter)
	}
	return g.gw.Write(p)
}

func (g *gzipResponseWriter) Flush() {
	if g.gw != nil {
		_ = g.gw.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) Close() {
	if g.gw != nil {
		_ = g.gw.Close()
		g.gw.Reset(io.Discard)
		gzipPool.Put(g.gw)
		g.gw = nil
	}
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead || r.URL.Path == "/api/events" || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		grw := &gzipResponseWriter{ResponseWriter: w}
		defer grw.Close()
		next.ServeHTTP(grw, r)
	})
}

func spaHandler(distFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(distFS))
	indexBytes, _ := fs.ReadFile(distFS, "index.html")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		cleaned := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if cleaned == "" || cleaned == "." {
			cleaned = "index.html"
		}
		if cleaned != "index.html" {
			if info, err := fs.Stat(distFS, cleaned); err == nil && !info.IsDir() {
				if strings.HasPrefix(cleaned, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		if len(indexBytes) == 0 {
			var err error
			indexBytes, err = fs.ReadFile(distFS, "index.html")
			if err != nil {
				http.Error(w, "frontend unavailable", http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}
