//go:build darwin

// Package platform constructs OS-appropriate collector implementations for entrypoints.
package platform

import (
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/platform/darwin"
)

// NewPlatformCollector returns the macOS platform collector stub.
func NewPlatformCollector() collector.PlatformCollector {
	return darwin.NewCollector()
}

// NewSelfProcessProbe returns nil until macOS collector support is implemented.
func NewSelfProcessProbe() collector.SelfProcessProbe {
	return nil
}
