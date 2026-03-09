package osdetect

import (
	"context"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugin"
)

// Detector guesses the operating system from the ICMP TTL value.
type Detector struct{}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "os-detect",
		Priority: 15,
		Requires: []string{"none"},
		Provides: []string{"os"},
	}
}

// Detect reads the TTL stored by the ICMP discoverer and infers the OS family.
func (d *Detector) Detect(_ context.Context, dev *device.Device) error {
	if dev.Extras == nil {
		return nil
	}

	// Already detected.
	if _, ok := dev.Extras["os"]; ok {
		return nil
	}

	ttl, ok := dev.Extras["ttl"]
	if !ok {
		return nil
	}

	ttlVal, ok := ttl.(int)
	if !ok {
		return nil
	}

	os := guessOS(ttlVal)
	if os != "" {
		dev.Extras["os"] = os
	}
	return nil
}

// guessOS infers the OS family from the observed TTL. The actual TTL is
// decremented by each hop, so we match against known initial values.
func guessOS(ttl int) string {
	switch {
	case ttl <= 0:
		return ""
	case ttl <= 64:
		return "Linux/macOS"
	case ttl <= 128:
		return "Windows"
	case ttl <= 255:
		return "Network"
	default:
		return ""
	}
}
