package forrellatweb

import "embed"

// DistFS embeds the production-built Vite client assets.
//
//go:embed dist/client/*
var DistFS embed.FS
