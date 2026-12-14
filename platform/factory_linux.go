//go:build linux

// Package platform constructs OS-appropriate collector implementations for entrypoints.
package platform

import (
	"github.com/memory-spike/memguard/internal/collector"
	"github.com/memory-spike/memguard/platform/internal/sysprobe"
	"github.com/memory-spike/memguard/platform/linux"
)

// NewPlatformCollector returns the Linux platform collector.
func NewPlatformCollector() collector.PlatformCollector {
	return linux.NewCollector()
}

// NewSelfProcessProbe returns the OS-level process probe for MemGuard self-monitoring.
func NewSelfProcessProbe() collector.SelfProcessProbe {
	return sysprobe.SelfProcessProbe
}
