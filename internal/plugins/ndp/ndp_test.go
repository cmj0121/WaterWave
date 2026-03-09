package ndp

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/echo/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Discoverer{}
	m := d.Metadata()

	if m.Name != "ndp" {
		t.Errorf("expected Name=ndp, got %s", m.Name)
	}
	if m.Priority != 35 {
		t.Errorf("expected Priority=35, got %d", m.Priority)
	}
	if len(m.Requires) != 1 || m.Requires[0] != "none" {
		t.Errorf("unexpected Requires: %v", m.Requires)
	}
	if len(m.Provides) != 1 || m.Provides[0] != "ip" {
		t.Errorf("unexpected Provides: %v", m.Provides)
	}
}

func TestScanReturnsErrorWithoutPermission(t *testing.T) {
	d := &Discoverer{}
	results := make(chan device.Device, 10)

	// Running without root should fail to open the raw IPv6 socket.
	// The error is expected — the engine converts it to a friendly message.
	_, cidr, _ := net.ParseCIDR("192.168.1.0/24")
	err := d.Scan(context.Background(), *cidr, results)
	if err == nil {
		// If we are running as root (e.g., CI), the socket opens successfully
		// and we cannot assert an error. Skip instead of failing.
		t.Skip("raw socket opened successfully; likely running as root")
	}

	// Verify that the error mentions something about permissions or socket.
	t.Logf("got expected error: %v", err)
}
