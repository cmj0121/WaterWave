package tui

import (
	"net"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

// MockDevices returns a set of fake devices for TUI development.
func MockDevices() []device.Device {
	return []device.Device{
		{
			IP:           net.IPv4(192, 168, 1, 1),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x01, 0x01, 0x01},
			Hostnames:    []string{"gateway"},
			Vendor:       "Ubiquiti",
			Latency:      1 * time.Millisecond,
			FirstSeen:    time.Now().Add(-5 * time.Minute),
			DiscoveredBy: []string{"arp"},
		},
		{
			IP:           net.IPv4(192, 168, 1, 10),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x02, 0x02, 0x02},
			Hostnames:    []string{"macbook"},
			Vendor:       "Apple",
			Latency:      2 * time.Millisecond,
			FirstSeen:    time.Now().Add(-4 * time.Minute),
			DiscoveredBy: []string{"arp", "mdns"},
			Extras: map[string]any{
				"mdns.services": "_ssh._tcp, _http._tcp",
			},
		},
		{
			IP:           net.IPv4(192, 168, 1, 42),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x03, 0x03, 0x03},
			Hostnames:    []string{"pi.local", "raspberrypi"},
			Vendor:       "Raspberry Pi",
			Latency:      5 * time.Millisecond,
			FirstSeen:    time.Now().Add(-3 * time.Minute),
			DiscoveredBy: []string{"arp", "mdns"},
			Extras: map[string]any{
				"mdns.services": "_ssh._tcp, _http._tcp",
			},
		},
		{
			IP:           net.IPv4(192, 168, 1, 100),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x04, 0x04, 0x04},
			Hostnames:    nil,
			Vendor:       "Samsung",
			Latency:      3 * time.Millisecond,
			FirstSeen:    time.Now().Add(-2 * time.Minute),
			DiscoveredBy: []string{"arp"},
		},
		{
			IP:           net.IPv4(192, 168, 1, 155),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x05, 0x05, 0x05},
			Hostnames:    []string{"iphone"},
			Vendor:       "Apple",
			Latency:      4 * time.Millisecond,
			FirstSeen:    time.Now().Add(-1 * time.Minute),
			DiscoveredBy: []string{"arp"},
		},
		{
			IP:           net.IPv4(192, 168, 1, 200),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x06, 0x06, 0x06},
			Hostnames:    []string{"printer.local"},
			Vendor:       "HP",
			Latency:      8 * time.Millisecond,
			FirstSeen:    time.Now().Add(-30 * time.Second),
			DiscoveredBy: []string{"arp", "mdns"},
			Extras: map[string]any{
				"mdns.services": "_ipp._tcp, _printer._tcp",
			},
		},
	}
}
