package web

import "embed"

// Dist holds the compiled Vite production bundle served by the Go HTTP server.
//
//go:embed all:dist
var Dist embed.FS
