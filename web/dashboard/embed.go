// Package dashboard embeds the self-contained local web UI assets.
package dashboard

import "embed"

// FS holds the local-only dashboard HTML/CSS/JS assets (zero external network dependencies).
//
//go:embed index.html styles.css app.js
var FS embed.FS
