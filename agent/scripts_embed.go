package agent

// scripts_embed.go — the embedded screenshot helper scripts (webshot/annotate), released into the working directory at runtime.

import (
	_ "embed"
)

//go:embed scripts/webshot.py
var webshotScript string

//go:embed scripts/annotate.py
var annotateScript string
