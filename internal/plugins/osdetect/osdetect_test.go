package osdetect

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/echo/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Detector{}
	m := d.Metadata()
	if m.Name != "os-detect" {
		t.Errorf("expected Name=os-detect, got %q", m.Name)
	}
	if m.Priority != 15 {
		t.Errorf("expected Priority=15, got %d", m.Priority)
	}
}

func TestDetectLinux(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"ttl": 64},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Linux/macOS" {
		t.Errorf("expected os=Linux/macOS, got %v", dev.Extras["os"])
	}
}

func TestDetectWindows(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"ttl": 128},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Windows" {
		t.Errorf("expected os=Windows, got %v", dev.Extras["os"])
	}
}

func TestDetectNetwork(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"ttl": 255},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Network" {
		t.Errorf("expected os=Network, got %v", dev.Extras["os"])
	}
}

func TestDetectHopDecrement(t *testing.T) {
	d := &Detector{}
	// TTL 62 = original 64 minus 2 hops → Linux/macOS
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"ttl": 62},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Linux/macOS" {
		t.Errorf("expected os=Linux/macOS, got %v", dev.Extras["os"])
	}
}

func TestDetectWindowsHopDecrement(t *testing.T) {
	d := &Detector{}
	// TTL 126 = original 128 minus 2 hops → Windows
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"ttl": 126},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "Windows" {
		t.Errorf("expected os=Windows, got %v", dev.Extras["os"])
	}
}

func TestDetectNoTTL(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if _, ok := dev.Extras["os"]; ok {
		t.Error("should not set os when ttl is absent")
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
		Extras: map[string]any{"ttl": 128, "os": "CustomOS"},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Extras["os"] != "CustomOS" {
		t.Errorf("should preserve existing os, got %v", dev.Extras["os"])
	}
}
