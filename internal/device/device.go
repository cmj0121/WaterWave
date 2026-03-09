package device

import (
	"net"
	"strings"
	"time"
)

// Device represents a discovered network device.
type Device struct {
	IP           net.IP
	MAC          net.HardwareAddr
	Hostnames    []string
	Vendor       string
	Latency      time.Duration
	FirstSeen    time.Time
	DiscoveredBy []string
	Extras       map[string]any
}

// AddHostname appends name to d.Hostnames if not already present (case-insensitive).
func (d *Device) AddHostname(name string) {
	for _, h := range d.Hostnames {
		if strings.EqualFold(h, name) {
			return
		}
	}
	d.Hostnames = append(d.Hostnames, name)
}

// SetExtra sets an Extras key, initializing the map if needed.
func (d *Device) SetExtra(key string, value any) {
	if d.Extras == nil {
		d.Extras = make(map[string]any)
	}
	d.Extras[key] = value
}

// HasExtra returns true if the given Extras key is present.
func (d *Device) HasExtra(key string) bool {
	if d.Extras == nil {
		return false
	}
	_, ok := d.Extras[key]
	return ok
}
