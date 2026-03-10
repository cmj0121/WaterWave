package dns

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := New()
	m := d.Metadata()

	if m.Name != "dns" {
		t.Errorf("expected Name=dns, got %s", m.Name)
	}
	if m.Priority != 20 {
		t.Errorf("expected Priority=20, got %d", m.Priority)
	}
	if len(m.Requires) != 1 || m.Requires[0] != "none" {
		t.Errorf("expected Requires=[none], got %v", m.Requires)
	}
	if len(m.Provides) != 1 || m.Provides[0] != "hostname" {
		t.Errorf("expected Provides=[hostname], got %v", m.Provides)
	}
}

func TestDetect_Loopback(t *testing.T) {
	// Use a fake resolver that returns a known name with trailing dot.
	original := lookupAddr
	lookupAddr = func(ctx context.Context, addr string) ([]string, error) {
		if addr == "127.0.0.1" {
			return []string{"localhost."}, nil
		}
		return nil, nil
	}
	defer func() { lookupAddr = original }()

	d := New()
	dev := &device.Device{IP: net.ParseIP("127.0.0.1")}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(dev.Hostnames) == 0 {
		t.Fatal("expected at least one hostname")
	}

	found := false
	for _, h := range dev.Hostnames {
		if h == "localhost" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected 'localhost' in hostnames, got %v", dev.Hostnames)
	}
}

func TestDetect_Dedup(t *testing.T) {
	original := lookupAddr
	lookupAddr = func(ctx context.Context, addr string) ([]string, error) {
		return []string{"myhost.", "myhost."}, nil
	}
	defer func() { lookupAddr = original }()

	d := New()
	dev := &device.Device{
		IP:        net.ParseIP("10.0.0.1"),
		Hostnames: []string{"myhost"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	count := 0
	for _, h := range dev.Hostnames {
		if h == "myhost" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 'myhost', got %d in %v", count, dev.Hostnames)
	}
}

func TestDetect_NilIP(t *testing.T) {
	d := New()
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("expected no error for nil IP, got %v", err)
	}

	if len(dev.Hostnames) != 0 {
		t.Errorf("expected no hostnames for nil IP, got %v", dev.Hostnames)
	}
}
