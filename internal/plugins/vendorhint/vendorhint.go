package vendorhint

import (
	"context"
	"strings"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector infers vendor from enrichment data when OUI lookup fails.
// Runs at low priority so other detectors populate Extras first.
type Detector struct{}

func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "vendor-hint",
		Priority: 90,
		Requires: []string{"ip"},
		Provides: []string{"vendor"},
	}
}

type hint struct {
	substr string
	vendor string
}

// serviceHints lists mDNS service types mapped to vendor names.
// Ordered slice ensures deterministic matching when multiple patterns match.
var serviceHints = []hint{
	{"_airplay._tcp", "Apple"},
	{"_raop._tcp", "Apple"},
	{"_companion-link", "Apple"},
	{"_homekit._tcp", "Apple"},
	{"_googlecast._tcp", "Google"},
	{"_googlezone._tcp", "Google"},
	{"_spotify-connect", "Spotify"},
	{"_hue._tcp", "Philips"},
	{"_sonos._tcp", "Sonos"},
	{"_amzn-wplay._tcp", "Amazon"},
	{"_alexa._tcp", "Amazon"},
}

// titleHints lists substrings found in HTTP titles mapped to vendor names.
var titleHints = []hint{
	{"synology", "Synology"},
	{"mikrotik", "MikroTik"},
	{"ubiquiti", "Ubiquiti"},
	{"unifi", "Ubiquiti"},
	{"tp-link", "TP-Link"},
	{"netgear", "NETGEAR"},
	{"asus", "ASUS"},
	{"linksys", "Linksys"},
	{"d-link", "D-Link"},
	{"hikvision", "Hikvision"},
	{"qnap", "QNAP"},
	{"openwrt", "OpenWrt"},
	{"pfsense", "Netgate"},
	{"fortigate", "Fortinet"},
}

// osHints lists OS detection strings mapped to vendor names.
var osHints = []hint{
	{"macos", "Apple"},
	{"ios", "Apple"},
	{"windows", "Microsoft"},
}

func (d *Detector) Detect(_ context.Context, dev *device.Device) error {
	if dev.Vendor != "" {
		return nil
	}

	// Try mDNS services.
	if v := matchExtra(dev, "mdns.services", serviceHints); v != "" {
		dev.Vendor = v
		return nil
	}

	// Try HTTP title.
	if v := matchExtra(dev, "http.title", titleHints); v != "" {
		dev.Vendor = v
		return nil
	}

	// Try OS detection.
	if v := matchExtra(dev, "os", osHints); v != "" {
		dev.Vendor = v
		return nil
	}

	return nil
}

// matchExtra extracts a string from dev.Extras[key] and returns the vendor
// for the first matching hint, or "" if none match.
func matchExtra(dev *device.Device, key string, hints []hint) string {
	val, ok := dev.Extras[key]
	if !ok {
		return ""
	}
	s, ok := val.(string)
	if !ok {
		return ""
	}
	lower := strings.ToLower(s)
	for _, h := range hints {
		if strings.Contains(lower, h.substr) {
			return h.vendor
		}
	}
	return ""
}
