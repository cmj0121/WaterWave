package engine_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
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
		Subnet: testSubnet(),
		Logger: zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	err := e.Run(context.Background(), out)
	if err != nil {
		t.Fatal(err)
	}

	// Streaming engine emits each time a device arrives — same IP emits twice.
	// The last emission should have the fully merged data.
	var last device.Device
	var count int
	for d := range out {
		last = d
		count++
	}

	if count != 2 {
		t.Fatalf("expected 2 emissions (streaming), got %d", count)
	}

	if last.MAC == nil {
		t.Error("MAC should be preserved from disc-a")
	}
	if len(last.Hostnames) != 1 || last.Hostnames[0] != "myhost" {
		t.Errorf("hostnames = %v, want [myhost]", last.Hostnames)
	}
	if len(last.DiscoveredBy) != 2 {
		t.Errorf("discoveredBy = %v, want 2 entries", last.DiscoveredBy)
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

// slowDiscoverer blocks until context is cancelled.
type slowDiscoverer struct{ name string }

func (s slowDiscoverer) Metadata() plugin.Meta {
	return plugin.Meta{Name: s.name, Priority: 10}
}

func (s slowDiscoverer) Scan(ctx context.Context, _ net.IPNet, _ chan<- device.Device) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestEngineRespectsContextCancellation(t *testing.T) {
	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(slowDiscoverer{name: "slow"})

	e := engine.New(reg, engine.Config{
		Subnet: testSubnet(),
		Logger: zerolog.Nop(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan device.Device, 16)

	done := make(chan error, 1)
	go func() {
		done <- e.Run(ctx, out)
	}()

	// Cancel after a short delay.
	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("engine did not stop after context cancellation")
	}

	// Output channel should be closed.
	_, ok := <-out
	if ok {
		t.Error("expected output channel to be closed")
	}
}

func TestEngineStreamsDevicesAsTheyArrive(t *testing.T) {
	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(mockDiscoverer{
		name: "fast",
		devices: []device.Device{
			{IP: net.IPv4(192, 168, 1, 1)},
			{IP: net.IPv4(192, 168, 1, 2)},
			{IP: net.IPv4(192, 168, 1, 3)},
		},
	})
	reg.RegisterDetector(mockDetector{name: "tagger", tag: "Streamed"})

	e := engine.New(reg, engine.Config{
		Subnet: testSubnet(),
		Logger: zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	_ = e.Run(context.Background(), out)

	var devices []device.Device
	for d := range out {
		devices = append(devices, d)
	}

	if len(devices) != 3 {
		t.Fatalf("expected 3 streamed devices, got %d", len(devices))
	}

	// Each device should have been enriched by the detector.
	for _, d := range devices {
		if d.Vendor != "Streamed" {
			t.Errorf("device %s vendor = %q, want %q", d.IP, d.Vendor, "Streamed")
		}
	}
}

func TestEngineEmitsSelfDevice(t *testing.T) {
	reg := plugin.NewRegistry()

	selfIP := net.IPv4(192, 168, 1, 50)
	selfMAC := net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}

	e := engine.New(reg, engine.Config{
		Subnet:  testSubnet(),
		SelfIP:  selfIP,
		SelfMAC: selfMAC,
		Logger:  zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	_ = e.Run(context.Background(), out)

	var devices []device.Device
	for d := range out {
		devices = append(devices, d)
	}

	if len(devices) != 1 {
		t.Fatalf("expected 1 self-device, got %d", len(devices))
	}

	d := devices[0]
	if !d.IP.Equal(selfIP) {
		t.Errorf("self IP = %v, want %v", d.IP, selfIP)
	}
	if d.MAC.String() != selfMAC.String() {
		t.Errorf("self MAC = %v, want %v", d.MAC, selfMAC)
	}
	if len(d.DiscoveredBy) != 1 || d.DiscoveredBy[0] != "self" {
		t.Errorf("discoveredBy = %v, want [self]", d.DiscoveredBy)
	}
	if d.Extras["self"] != true {
		t.Error("self device should have extras[self]=true")
	}
}

// failingDiscoverer returns a permission error.
type failingDiscoverer struct {
	name string
	err  error
}

func (f failingDiscoverer) Metadata() plugin.Meta {
	return plugin.Meta{Name: f.name, Priority: 10}
}

func (f failingDiscoverer) Scan(_ context.Context, _ net.IPNet, _ chan<- device.Device) error {
	return f.err
}

// ouiMockDetector only sets vendor when MAC is present — mirrors real OUI behavior.
type ouiMockDetector struct{}

func (o ouiMockDetector) Metadata() plugin.Meta {
	return plugin.Meta{Name: "oui-mock", Priority: 10}
}

func (o ouiMockDetector) Detect(_ context.Context, d *device.Device) error {
	if len(d.MAC) < 3 || d.Vendor != "" {
		return nil
	}
	d.Vendor = "MockVendor"
	return nil
}

func TestEngineRerunsDetectorsWhenMACArrivesLater(t *testing.T) {
	ip := net.IPv4(192, 168, 1, 42)
	mac := net.HardwareAddr{0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03}

	reg := plugin.NewRegistry()
	// First discoverer finds IP only (like ICMP).
	reg.RegisterDiscoverer(mockDiscoverer{
		name:    "icmp-like",
		devices: []device.Device{{IP: ip, DiscoveredBy: []string{"icmp"}}},
	})
	// Second discoverer finds IP+MAC (like ARP).
	reg.RegisterDiscoverer(mockDiscoverer{
		name:    "arp-like",
		devices: []device.Device{{IP: ip, MAC: mac, DiscoveredBy: []string{"arp"}}},
	})
	// OUI-like detector only works when MAC is present.
	reg.RegisterDetector(ouiMockDetector{})

	e := engine.New(reg, engine.Config{
		Subnet: testSubnet(),
		Logger: zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	_ = e.Run(context.Background(), out)

	var last device.Device
	for d := range out {
		last = d
	}

	if last.Vendor != "MockVendor" {
		t.Errorf("vendor = %q, want %q — detectors should re-run when MAC arrives after initial discovery", last.Vendor, "MockVendor")
	}
}

func TestEngineReportsPluginErrors(t *testing.T) {
	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(failingDiscoverer{
		name: "arp",
		err:  fmt.Errorf("socket: Operation not permitted"),
	})

	errCh := make(chan engine.ScanError, 16)
	e := engine.New(reg, engine.Config{
		Subnet: testSubnet(),
		Logger: zerolog.Nop(),
		Errors: errCh,
	})

	out := make(chan device.Device, 16)
	_ = e.Run(context.Background(), out)

	// Drain output.
	for range out {
	}

	select {
	case se := <-errCh:
		if se.Plugin != "arp" {
			t.Errorf("error plugin = %q, want %q", se.Plugin, "arp")
		}
		if !strings.Contains(se.Message, "elevated privileges") {
			t.Errorf("expected friendly message, got %q", se.Message)
		}
	default:
		t.Error("expected a ScanError to be sent on the error channel")
	}
}

func TestEngineMarksGatewayDevice(t *testing.T) {
	gwIP := net.IPv4(192, 168, 1, 1)

	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(mockDiscoverer{
		name: "mock",
		devices: []device.Device{
			{IP: gwIP},
			{IP: net.IPv4(192, 168, 1, 2)},
		},
	})

	e := engine.New(reg, engine.Config{
		Subnet:    testSubnet(),
		GatewayIP: gwIP,
		Logger:    zerolog.Nop(),
	})

	out := make(chan device.Device, 16)
	_ = e.Run(context.Background(), out)

	var gwDevice device.Device
	var otherDevice device.Device
	for d := range out {
		if d.IP.Equal(gwIP) {
			gwDevice = d
		} else {
			otherDevice = d
		}
	}

	if gwDevice.Extras == nil || gwDevice.Extras["gateway"] != true {
		t.Error("gateway device should have extras[gateway]=true")
	}
	if otherDevice.Extras != nil && otherDevice.Extras["gateway"] == true {
		t.Error("non-gateway device should not have gateway flag")
	}
}

func TestEngineEmitsPluginEvents(t *testing.T) {
	reg := plugin.NewRegistry()
	reg.RegisterDiscoverer(&mockDiscoverer{
		name:    "test-disc",
		devices: []device.Device{{IP: net.IPv4(10, 0, 0, 1)}},
	})
	reg.RegisterDetector(&mockDetector{
		name: "test-det",
		tag:  "TestVendor",
	})

	evCh := make(chan engine.PluginEvent, 32)
	e := engine.New(reg, engine.Config{
		Subnet: testSubnet(),
		Logger: zerolog.Nop(),
		Events: evCh,
	})

	out := make(chan device.Device, 16)
	if err := e.Run(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	// Drain devices.
	for range out {
	}
	close(evCh)

	events := make(map[string][]string) // plugin → phases
	for ev := range evCh {
		events[ev.Plugin] = append(events[ev.Plugin], ev.Phase)
	}

	// Discoverer should have start and done.
	discPhases := events["test-disc"]
	if len(discPhases) < 2 {
		t.Fatalf("expected start+done for discoverer, got %v", discPhases)
	}
	if discPhases[0] != "start" || discPhases[len(discPhases)-1] != "done" {
		t.Errorf("discoverer phases: got %v, want [start ... done]", discPhases)
	}

	// Detector should have start and done.
	detPhases := events["test-det"]
	if len(detPhases) < 2 {
		t.Fatalf("expected start+done for detector, got %v", detPhases)
	}
	if detPhases[0] != "start" || detPhases[len(detPhases)-1] != "done" {
		t.Errorf("detector phases: got %v, want [start ... done]", detPhases)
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
