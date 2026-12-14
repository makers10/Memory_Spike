// Package migrations embeds versioned SQLite schema scripts.
package migrations

import "embed"

// FS contains ordered SQL migration files (*.sql).
//
//go:embed *.sql
var FS embed.FS
