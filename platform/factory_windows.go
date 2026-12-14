//go:build windows

// Package platform constructs OS-appropriate collector implementations for entrypoints.
package platform

import (
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/platform/internal/sysprobe"
	"github.com/memory-spike/memguard/platform/windows"
)

// NewPlatformCollector returns the Windows platform collector.
func NewPlatformCollector() collector.PlatformCollector {
	return windows.NewCollector()
}

// NewSelfProcessProbe returns the OS-level process probe for MemGuard self-monitoring.
func NewSelfProcessProbe() collector.SelfProcessProbe {
	return sysprobe.SelfProcessProbe
}
