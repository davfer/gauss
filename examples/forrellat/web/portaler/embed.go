package portalerweb

import "embed"

// DistFS embeds the production-built Vite client assets for Portaler admin panel.
//
//go:embed dist/*
var DistFS embed.FS
