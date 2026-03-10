package oui

import (
	"context"
	"fmt"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Plugin implements the plugin.Detector interface for OUI vendor lookup.
// The ouiTable with 39K entries is in oui_table.go, generated from the
// IEEE OUI database (https://standards-oui.ieee.org/oui/oui.txt).
type Plugin struct{}

// Metadata returns the plugin metadata.
func (p *Plugin) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "oui",
		Priority: 10,
		Requires: []string{"none"},
		Provides: []string{"vendor"},
	}
}

// Detect looks up the vendor for the device's MAC address using the OUI table.
// It only sets the Vendor field if it is currently empty.
func (p *Plugin) Detect(_ context.Context, d *device.Device) error {
	if len(d.MAC) < 3 {
		return nil
	}

	if d.Vendor != "" {
		return nil
	}

	d.Vendor = Lookup(d.MAC)
	return nil
}

// Lookup returns the vendor for a MAC address using 24-bit (MA-L) prefix matching.
func Lookup(mac []byte) string {
	if len(mac) < 3 {
		return ""
	}

	prefix := fmt.Sprintf("%02X:%02X:%02X", mac[0], mac[1], mac[2])
	if vendor, ok := ouiTable[prefix]; ok {
		return vendor
	}

	return ""
}
