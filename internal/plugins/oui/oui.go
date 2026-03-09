package oui

import (
	"context"
	"fmt"
	"strings"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugin"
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

// Detect looks up the vendor for the device's MAC address using tiered OUI tables.
// It tries the most specific prefix first (36-bit MA-S, then 28-bit MA-M, then 24-bit MA-L).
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

// Lookup returns the vendor for a MAC address using tiered prefix matching.
// It tries 36-bit (MA-S), 28-bit (MA-M), then 24-bit (MA-L) prefixes.
func Lookup(mac []byte) string {
	if len(mac) < 3 {
		return ""
	}

	// Try 36-bit prefix (MA-S): XX:XX:XX:XX:X0 (first 4.5 bytes).
	if len(mac) >= 5 {
		prefix36 := strings.ToUpper(fmt.Sprintf("%02X:%02X:%02X:%02X:%01X",
			mac[0], mac[1], mac[2], mac[3], mac[4]>>4))
		if vendor, ok := ouiTableMAS[prefix36]; ok {
			return vendor
		}
	}

	// Try 28-bit prefix (MA-M): XX:XX:XX:X0 (first 3.5 bytes).
	if len(mac) >= 4 {
		prefix28 := strings.ToUpper(fmt.Sprintf("%02X:%02X:%02X:%01X",
			mac[0], mac[1], mac[2], mac[3]>>4))
		if vendor, ok := ouiTableMAM[prefix28]; ok {
			return vendor
		}
	}

	// Try 24-bit prefix (MA-L): XX:XX:XX (first 3 bytes).
	prefix24 := strings.ToUpper(fmt.Sprintf("%02X:%02X:%02X", mac[0], mac[1], mac[2]))
	if vendor, ok := ouiTable[prefix24]; ok {
		return vendor
	}

	return ""
}
