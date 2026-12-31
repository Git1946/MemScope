package web

import "embed"

// StaticFS embeds the entire web UI directly into the single Windows .exe binary.
//
//go:embed static/*
var StaticFS embed.FS
