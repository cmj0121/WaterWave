package engine_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/engine"
	"github.com/xrspace/echo/internal/plugin"
)

// mockDiscoverer sends predefined devices then returns.
type mockDiscoverer struct {
	name    string
	devices []device.Device
}

func (m mockDiscoverer) Metadata() plugin.Meta {
	return plugin.Meta{Name: m.name, Priority: 10}
}

func (m mockDiscoverer) Scan(_ context.Context, _ net.IPNet, results chan<- device.Device) error {
	for _, d := range m.devices {
		results <- d
	}
	return nil
}

// mockDetector appends a tag to the vendor field.
type mockDetector struct {
	name string
	tag  string
}

func (m mockDetector) Metadata() plugin.Meta {
	return plugin.Meta{Name: m.name, Priority: 10}
}

func (m mockDetector) Detect(_ context.Context, d *device.Device) error {
	if d.Vendor == "" {
		d.Vendor = m.tag
	}
	return nil
}

func testSubnet() net.IPNet {
	_, n, _ := net.ParseCIDR("192.168.1.0/24")
	return *n
}

func TestEngineRunsDiscoverersAndCollectsDevices(t *testing.T) {
	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(mockDiscoverer{
		name: "mock",
		devices: []device.Device{
			{IP: net.IPv4(192, 168, 1, 1), MAC: net.HardwareAddr{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}},
			{IP: net.IPv4(192, 168, 1, 2)},
		},
	})

	e := engine.New(reg, engine.Config{
		Subnet:  testSubnet(),
		Logger:  zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	err := e.Run(context.Background(), out)
	if err != nil {
		t.Fatal(err)
	}

	var devices []device.Device
	for d := range out {
		devices = append(devices, d)
	}

	if len(devices) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(devices))
	}
}

func TestEngineMergesFromMultipleDiscoverers(t *testing.T) {
	reg := plugin.NewRegistry()
	ip := net.IPv4(192, 168, 1, 10)

	reg.RegisterDiscoverer(mockDiscoverer{
		name:    "disc-a",
		devices: []device.Device{{IP: ip, MAC: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x01, 0x01, 0x01}, DiscoveredBy: []string{"disc-a"}}},
	})
	reg.RegisterDiscoverer(mockDiscoverer{
		name:    "disc-b",
		devices: []device.Device{{IP: ip, Hostnames: []string{"myhost"}, DiscoveredBy: []string{"disc-b"}}},
	})

	e := engine.New(reg, engine.Config{
		Subnet:  testSubnet(),
		Logger:  zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	err := e.Run(context.Background(), out)
	if err != nil {
		t.Fatal(err)
	}

	var devices []device.Device
	for d := range out {
		devices = append(devices, d)
	}

	if len(devices) != 1 {
		t.Fatalf("expected 1 merged device, got %d", len(devices))
	}

	d := devices[0]
	if d.MAC == nil {
		t.Error("MAC should be preserved from disc-a")
	}
	if len(d.Hostnames) != 1 || d.Hostnames[0] != "myhost" {
		t.Errorf("hostnames = %v, want [myhost]", d.Hostnames)
	}
	if len(d.DiscoveredBy) != 2 {
		t.Errorf("discoveredBy = %v, want 2 entries", d.DiscoveredBy)
	}
}

func TestEngineRunsDetectorPipeline(t *testing.T) {
	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(mockDiscoverer{
		name:    "mock",
		devices: []device.Device{{IP: net.IPv4(192, 168, 1, 1)}},
	})
	reg.RegisterDetector(mockDetector{name: "tagger", tag: "TestVendor"})

	e := engine.New(reg, engine.Config{
		Subnet:  testSubnet(),
		Logger:  zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	err := e.Run(context.Background(), out)
	if err != nil {
		t.Fatal(err)
	}

	d := <-out
	if d.Vendor != "TestVendor" {
		t.Errorf("vendor = %q, want %q", d.Vendor, "TestVendor")
	}
}

func TestEngineSetsFirstSeen(t *testing.T) {
	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(mockDiscoverer{
		name:    "mock",
		devices: []device.Device{{IP: net.IPv4(10, 0, 0, 1)}},
	})

	e := engine.New(reg, engine.Config{
		Subnet:  testSubnet(),
		Logger:  zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	before := time.Now()
	_ = e.Run(context.Background(), out)

	d := <-out
	if d.FirstSeen.Before(before) {
		t.Error("FirstSeen should be set by engine")
	}
}

func TestEngineWithNoDiscoverers(t *testing.T) {
	reg := plugin.NewRegistry()

	e := engine.New(reg, engine.Config{
		Subnet:  testSubnet(),
		Logger:  zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	err := e.Run(context.Background(), out)
	if err != nil {
		t.Fatal(err)
	}

	var count int
	for range out {
		count++
	}
	if count != 0 {
		t.Errorf("expected 0 devices, got %d", count)
	}
}
