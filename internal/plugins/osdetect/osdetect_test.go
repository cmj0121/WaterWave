package osdetect

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Detector{}
	m := d.Metadata()
	if m.Name != "os-detect" {
		t.Errorf("expected Name=os-detect, got %q", m.Name)
	}
	if m.Priority != 45 {
		t.Errorf("expected Priority=45, got %d", m.Priority)
	}
}

func TestDetectWindows(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"open_ports": "445/microsoft-ds, 3389/rdp"},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Windows" {
		t.Errorf("expected os=Windows, got %v", dev.Extras["os"])
	}
}

func TestDetectWindowsNetBIOS(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP: net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{
			"open_ports":   "445/microsoft-ds",
			"netbios.name": "MYPC",
		},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Windows" {
		t.Errorf("expected os=Windows, got %v", dev.Extras["os"])
	}
}

func TestDetectLinux(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"open_ports": "22/ssh, 80/http"},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Linux" {
		t.Errorf("expected os=Linux, got %v", dev.Extras["os"])
	}
}

func TestDetectMacOS(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"open_ports": "22/ssh, 5353/mdns, 631/ipp"},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "macOS" {
		t.Errorf("expected os=macOS, got %v", dev.Extras["os"])
	}
}

func TestDetectNetwork(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"open_ports": "53/domain"},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Network" {
		t.Errorf("expected os=Network, got %v", dev.Extras["os"])
	}
}

func TestDetectNoPorts(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if _, ok := dev.Extras["os"]; ok {
		t.Error("should not set os when no ports data")
	}
}

func TestDetectNilExtras(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
}

func TestDetectSkipsIfAlreadySet(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"open_ports": "3389/rdp", "os": "CustomOS"},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "CustomOS" {
		t.Errorf("should preserve existing os, got %v", dev.Extras["os"])
	}
}
