package portscan

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestDetectorMetadata(t *testing.T) {
	d := &Detector{}
	meta := d.Metadata()

	if meta.Name != "portscan" {
		t.Errorf("name = %q, want %q", meta.Name, "portscan")
	}
	if meta.Priority != 40 {
		t.Errorf("priority = %d, want %d", meta.Priority, 40)
	}
}

func TestDetectOpenPorts(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, addr string, _ time.Duration) error {
		// Simulate port 22 and 80 open, others closed.
		if strings.HasSuffix(addr, ":22") || strings.HasSuffix(addr, ":80") {
			return nil
		}
		return fmt.Errorf("connection refused")
	}
	defer func() { dialFunc = original }()

	d := &Detector{
		Timeout: time.Second,
		Ports:   []Port{{22, "ssh"}, {80, "http"}, {443, "https"}},
	}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	ports, ok := dev.Extras["open_ports"]
	if !ok {
		t.Fatal("expected open_ports in Extras")
	}
	s := ports.(string)
	if !strings.Contains(s, "22/ssh") {
		t.Errorf("expected 22/ssh in %q", s)
	}
	if !strings.Contains(s, "80/http") {
		t.Errorf("expected 80/http in %q", s)
	}
	if strings.Contains(s, "443") {
		t.Errorf("port 443 should not be open in %q", s)
	}
}

func TestDetectNoPorts(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) error {
		return fmt.Errorf("connection refused")
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when no ports open")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) error {
		return nil
	}
	defer func() { dialFunc = original }()

	d := &Detector{
		Timeout: time.Second,
		Ports:   []Port{{22, "ssh"}},
	}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"open_ports": "80/http"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["open_ports"] != "80/http" {
		t.Error("should not overwrite existing open_ports")
	}
}

func TestDetectPortsSorted(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) error {
		return nil // all ports open
	}
	defer func() { dialFunc = original }()

	d := &Detector{
		Timeout: time.Second,
		Ports:   []Port{{443, "https"}, {22, "ssh"}, {80, "http"}},
	}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	s := dev.Extras["open_ports"].(string)
	expected := "22/ssh, 80/http, 443/https"
	if s != expected {
		t.Errorf("open_ports = %q, want %q", s, expected)
	}
}

func TestDetectContextCancellation(t *testing.T) {
	original := dialFunc
	dialFunc = func(ctx context.Context, _ string, _ time.Duration) error {
		<-ctx.Done()
		return ctx.Err()
	}
	defer func() { dialFunc = original }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	d := &Detector{
		Timeout: time.Second,
		Ports:   []Port{{22, "ssh"}},
	}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(ctx, dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras on cancelled context")
	}
}
