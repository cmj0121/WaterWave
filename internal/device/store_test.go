package device_test

import (
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestStoreMergeNewDevice(t *testing.T) {
	s := device.NewStore()
	s.Merge(device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		MAC:    net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x01, 0x01, 0x01},
		Vendor: "Ubiquiti",
	})

	all := s.All()
	if len(all) != 1 {
		t.Fatalf("expected 1 device, got %d", len(all))
	}
	if all[0].Vendor != "Ubiquiti" {
		t.Errorf("vendor = %q, want %q", all[0].Vendor, "Ubiquiti")
	}
}

func TestStoreMergeByIP(t *testing.T) {
	s := device.NewStore()
	ip := net.IPv4(192, 168, 1, 10)

	s.Merge(device.Device{
		IP:           ip,
		MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x01, 0x01, 0x01},
		DiscoveredBy: []string{"arp"},
	})
	s.Merge(device.Device{
		IP:           ip,
		Hostnames:    []string{"macbook"},
		Vendor:       "Apple",
		DiscoveredBy: []string{"mdns"},
	})

	all := s.All()
	if len(all) != 1 {
		t.Fatalf("expected 1 device after merge, got %d", len(all))
	}
	d := all[0]

	if d.MAC == nil {
		t.Error("MAC should be preserved from first merge")
	}
	if d.Vendor != "Apple" {
		t.Errorf("vendor = %q, want %q", d.Vendor, "Apple")
	}
	if len(d.Hostnames) != 1 || d.Hostnames[0] != "macbook" {
		t.Errorf("hostnames = %v, want [macbook]", d.Hostnames)
	}
	if len(d.DiscoveredBy) != 2 {
		t.Errorf("discoveredBy = %v, want 2 entries", d.DiscoveredBy)
	}
}

func TestStoreMergeDeduplicatesHostnames(t *testing.T) {
	s := device.NewStore()
	ip := net.IPv4(10, 0, 0, 1)

	s.Merge(device.Device{IP: ip, Hostnames: []string{"gw", "router"}})
	s.Merge(device.Device{IP: ip, Hostnames: []string{"router", "gateway"}})

	d := s.All()[0]
	if len(d.Hostnames) != 3 {
		t.Errorf("hostnames = %v, want 3 unique entries", d.Hostnames)
	}
}

func TestStoreMergeDeduplicatesDiscoveredBy(t *testing.T) {
	s := device.NewStore()
	ip := net.IPv4(10, 0, 0, 1)

	s.Merge(device.Device{IP: ip, DiscoveredBy: []string{"arp"}})
	s.Merge(device.Device{IP: ip, DiscoveredBy: []string{"arp"}})
	s.Merge(device.Device{IP: ip, DiscoveredBy: []string{"mdns"}})

	d := s.All()[0]
	if len(d.DiscoveredBy) != 2 {
		t.Errorf("discoveredBy = %v, want [arp mdns]", d.DiscoveredBy)
	}
}

func TestStoreMergeKeepsLowestLatency(t *testing.T) {
	s := device.NewStore()
	ip := net.IPv4(10, 0, 0, 1)

	s.Merge(device.Device{IP: ip, Latency: 5 * time.Millisecond})
	s.Merge(device.Device{IP: ip, Latency: 2 * time.Millisecond})
	s.Merge(device.Device{IP: ip, Latency: 8 * time.Millisecond})

	d := s.All()[0]
	if d.Latency != 2*time.Millisecond {
		t.Errorf("latency = %v, want 2ms", d.Latency)
	}
}

func TestStoreMergeExtrasNoOverwrite(t *testing.T) {
	s := device.NewStore()
	ip := net.IPv4(10, 0, 0, 1)

	s.Merge(device.Device{IP: ip, Extras: map[string]any{"a": "first"}})
	s.Merge(device.Device{IP: ip, Extras: map[string]any{"a": "second", "b": "new"}})

	d := s.All()[0]
	if d.Extras["a"] != "first" {
		t.Errorf("extras[a] = %v, want 'first' (should not overwrite)", d.Extras["a"])
	}
	if d.Extras["b"] != "new" {
		t.Errorf("extras[b] = %v, want 'new'", d.Extras["b"])
	}
}

func TestStoreMergeAndGet(t *testing.T) {
	s := device.NewStore()
	ip := net.IPv4(192, 168, 1, 50)

	// First merge: new IP.
	d, isNew := s.MergeAndGet(device.Device{IP: ip, Vendor: "TestCo"})
	if !isNew {
		t.Error("expected isNew=true for first merge")
	}
	if d.Vendor != "TestCo" {
		t.Errorf("vendor = %q, want %q", d.Vendor, "TestCo")
	}

	// Second merge: same IP, should not be new.
	d2, isNew2 := s.MergeAndGet(device.Device{IP: ip, Hostnames: []string{"host1"}})
	if isNew2 {
		t.Error("expected isNew=false for second merge of same IP")
	}
	if d2.Vendor != "TestCo" {
		t.Errorf("vendor should be preserved, got %q", d2.Vendor)
	}
	if len(d2.Hostnames) != 1 || d2.Hostnames[0] != "host1" {
		t.Errorf("hostnames = %v, want [host1]", d2.Hostnames)
	}
}

func TestStoreMergeDoesNotOverwriteMAC(t *testing.T) {
	s := device.NewStore()
	ip := net.IPv4(10, 0, 0, 1)
	mac1 := net.HardwareAddr{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}
	mac2 := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}

	s.Merge(device.Device{IP: ip, MAC: mac1})
	s.Merge(device.Device{IP: ip, MAC: mac2})

	d := s.All()[0]
	if d.MAC.String() != mac1.String() {
		t.Errorf("MAC = %s, want %s (should keep first)", d.MAC, mac1)
	}
}
