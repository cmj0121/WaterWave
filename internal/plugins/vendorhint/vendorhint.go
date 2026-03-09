package vendorhint

import (
	"context"
	"strings"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugin"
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

// serviceHints maps mDNS service types to vendor names.
var serviceHints = map[string]string{
	"_airplay._tcp":    "Apple",
	"_raop._tcp":       "Apple",
	"_companion-link":  "Apple",
	"_homekit._tcp":    "Apple",
	"_googlecast._tcp": "Google",
	"_googlezone._tcp": "Google",
	"_spotify-connect": "Spotify",
	"_hue._tcp":        "Philips",
	"_sonos._tcp":      "Sonos",
	"_amzn-wplay._tcp": "Amazon",
	"_alexa._tcp":      "Amazon",
}

// titleHints maps substrings found in HTTP titles to vendor names.
var titleHints = map[string]string{
	"synology":  "Synology",
	"mikrotik":  "MikroTik",
	"ubiquiti":  "Ubiquiti",
	"unifi":     "Ubiquiti",
	"tp-link":   "TP-Link",
	"netgear":   "NETGEAR",
	"asus":      "ASUS",
	"linksys":   "Linksys",
	"d-link":    "D-Link",
	"hikvision": "Hikvision",
	"qnap":      "QNAP",
	"openwrt":   "OpenWrt",
	"pfsense":   "Netgate",
	"fortigate": "Fortinet",
}

// osHints maps OS detection strings to vendor names.
var osHints = map[string]string{
	"macos":   "Apple",
	"ios":     "Apple",
	"windows": "Microsoft",
}

func (d *Detector) Detect(_ context.Context, dev *device.Device) error {
	if dev.Vendor != "" {
		return nil
	}

	// Try mDNS services.
	if services, ok := dev.Extras["mdns.services"]; ok {
		if s, ok := services.(string); ok {
			lower := strings.ToLower(s)
			for svc, vendor := range serviceHints {
				if strings.Contains(lower, svc) {
					dev.Vendor = vendor
					return nil
				}
			}
		}
	}

	// Try HTTP title.
	if title, ok := dev.Extras["http.title"]; ok {
		if s, ok := title.(string); ok {
			lower := strings.ToLower(s)
			for substr, vendor := range titleHints {
				if strings.Contains(lower, substr) {
					dev.Vendor = vendor
					return nil
				}
			}
		}
	}

	// Try OS detection.
	if osStr, ok := dev.Extras["os"]; ok {
		if s, ok := osStr.(string); ok {
			lower := strings.ToLower(s)
			for substr, vendor := range osHints {
				if strings.Contains(lower, substr) {
					dev.Vendor = vendor
					return nil
				}
			}
		}
	}

	return nil
}
