package device

import (
	"net"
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
