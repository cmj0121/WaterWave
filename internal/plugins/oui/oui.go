package oui

import (
	"context"
	"fmt"
	"strings"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugin"
)

// ouiTable maps the first 3 bytes of a MAC address (uppercase, colon-separated)
// to a vendor name. This is a curated subset of the IEEE OUI registry.
var ouiTable = map[string]string{
	// Apple
	"00:1C:B3": "Apple",
	"3C:E0:72": "Apple",
	"A4:83:E7": "Apple",
	"F0:18:98": "Apple",
	"AC:DE:48": "Apple",

	// Samsung
	"00:1A:8A": "Samsung",
	"00:21:19": "Samsung",
	"8C:77:12": "Samsung",
	"F4:42:8F": "Samsung",

	// Google
	"3C:5A:B4": "Google",
	"F4:F5:D8": "Google",
	"A4:77:33": "Google",

	// Raspberry Pi Foundation
	"B8:27:EB": "Raspberry Pi",
	"DC:A6:32": "Raspberry Pi",
	"E4:5F:01": "Raspberry Pi",

	// Intel
	"00:1B:21": "Intel",
	"3C:97:0E": "Intel",
	"68:05:CA": "Intel",
	"A4:C4:94": "Intel",

	// Dell
	"00:14:22": "Dell",
	"18:03:73": "Dell",
	"F8:DB:88": "Dell",

	// HP / Hewlett-Packard
	"00:1A:4B": "HP",
	"3C:D9:2B": "HP",
	"94:57:A5": "HP",

	// Cisco
	"00:1A:A1": "Cisco",
	"00:1B:D4": "Cisco",
	"F4:CF:E2": "Cisco",

	// Ubiquiti
	"04:18:D6": "Ubiquiti",
	"24:5A:4C": "Ubiquiti",
	"FC:EC:DA": "Ubiquiti",

	// TP-Link
	"50:C7:BF": "TP-Link",
	"EC:08:6B": "TP-Link",
	"14:CC:20": "TP-Link",

	// Netgear
	"00:1F:33": "Netgear",
	"C4:3D:C7": "Netgear",
	"A4:2B:8C": "Netgear",

	// ASUS
	"00:1A:92": "ASUS",
	"2C:56:DC": "ASUS",
	"F4:6D:04": "ASUS",

	// Huawei
	"00:1E:10": "Huawei",
	"48:46:FB": "Huawei",
	"AC:CF:85": "Huawei",

	// Xiaomi
	"28:6C:07": "Xiaomi",
	"64:09:80": "Xiaomi",
	"F8:A4:5F": "Xiaomi",

	// Amazon
	"00:FC:8B": "Amazon",
	"40:B4:CD": "Amazon",
	"74:C2:46": "Amazon",

	// Microsoft
	"00:15:5D": "Microsoft",
	"00:50:F2": "Microsoft",
	"28:18:78": "Microsoft",

	// Sony
	"00:1D:0D": "Sony",
	"04:5D:4B": "Sony",
	"AC:9B:0A": "Sony",

	// LG Electronics
	"00:1C:62": "LG Electronics",
	"10:68:3F": "LG Electronics",
	"CC:2D:8C": "LG Electronics",

	// Lenovo
	"00:06:1B": "Lenovo",
	"28:D2:44": "Lenovo",
	"E8:2A:EA": "Lenovo",

	// Motorola
	"00:04:56": "Motorola",
	"00:0C:E5": "Motorola",
	"5C:5A:C7": "Motorola",

	// D-Link
	"00:1B:11": "D-Link",
	"1C:7E:E5": "D-Link",
	"FC:75:16": "D-Link",
}

// Plugin implements the plugin.Detector interface for OUI vendor lookup.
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

	prefix := strings.ToUpper(fmt.Sprintf("%02X:%02X:%02X", d.MAC[0], d.MAC[1], d.MAC[2]))

	if vendor, ok := ouiTable[prefix]; ok {
		d.Vendor = vendor
	}

	return nil
}
