package osdetect

import (
	"context"
	"strings"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector guesses the operating system from open ports and service info.
// It runs after portscan (priority 40) so open_ports data is available.
type Detector struct{}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "os-detect",
		Priority: 45,
		Requires: []string{"ports"},
		Provides: []string{"os"},
	}
}

// Detect reads open_ports and service data to infer the OS family.
func (d *Detector) Detect(_ context.Context, dev *device.Device) error {
	if dev.Extras == nil {
		return nil
	}

	// Already detected.
	if _, ok := dev.Extras["os"]; ok {
		return nil
	}

	portsRaw, ok := dev.Extras["open_ports"]
	if !ok {
		return nil
	}

	ports, ok := portsRaw.(string)
	if !ok || ports == "" {
		return nil
	}

	os := guessOS(ports, dev)
	if os != "" {
		dev.Extras["os"] = os
	}
	return nil
}

// guessOS infers the OS family from open ports and device metadata.
func guessOS(ports string, dev *device.Device) string {
	hasPort := func(p string) bool {
		return strings.Contains(ports, p)
	}

	hasNetBIOS := dev.Extras["netbios.name"] != nil

	switch {
	// Windows indicators: RDP or (SMB + NetBIOS).
	case hasPort("3389/rdp"):
		return "Windows"
	case hasPort("445/microsoft-ds") && hasNetBIOS:
		return "Windows"

	// Network equipment: only DNS/mDNS, no SSH/HTTP.
	case hasPort("53/domain") && !hasPort("22/ssh") && !hasPort("80/http"):
		return "Network"

	// Apple/macOS: mDNS + CUPS typical combo.
	case hasPort("5353/mdns") && hasPort("631/ipp"):
		return "macOS"

	// Linux: SSH without RDP.
	case hasPort("22/ssh") && !hasPort("3389/rdp"):
		return "Linux"

	// Generic: has web server.
	case hasPort("80/http") || hasPort("443/https"):
		return "Linux"
	}

	return ""
}
