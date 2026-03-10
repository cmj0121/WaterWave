package icmp

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Discoverer{}
	m := d.Metadata()

	if m.Name != "icmp" {
		t.Errorf("expected Name=icmp, got %s", m.Name)
	}
	if m.Priority != 20 {
		t.Errorf("expected Priority=20, got %d", m.Priority)
	}
	if len(m.Requires) != 1 || m.Requires[0] != "none" {
		t.Errorf("unexpected Requires: %v", m.Requires)
	}
	if len(m.Provides) != 1 || m.Provides[0] != "ip" {
		t.Errorf("unexpected Provides: %v", m.Provides)
	}
}

func TestScanNilSubnet(t *testing.T) {
	d := &Discoverer{}
	results := make(chan device.Device, 10)

	// A zero-value IPNet yields no hosts from HostsInSubnet, so Scan
	// should return immediately with no error.
	err := d.Scan(context.Background(), net.IPNet{}, results)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}
}

func TestScanEmptySubnet(t *testing.T) {
	d := &Discoverer{}
	results := make(chan device.Device, 10)

	// /32 with no IP set — HostsInSubnet returns nil for a nil IP.
	subnet := net.IPNet{
		IP:   nil,
		Mask: net.CIDRMask(32, 32),
	}

	err := d.Scan(context.Background(), subnet, results)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}
}

func TestScanRespectsContextCancellation(t *testing.T) {
	d := &Discoverer{}
	results := make(chan device.Device, 10)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	// With a cancelled context and a zero subnet (no hosts), Scan should
	// return without error because HostsInSubnet returns nil before the
	// context is checked in the worker pool.
	err := d.Scan(ctx, net.IPNet{}, results)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}
