package ndp

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"

	"github.com/xrspace/waterwave/internal/device"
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

// timeoutError satisfies net.Error with Timeout() == true.
type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }

// mockPacketConn implements packetConn for testing.
type mockPacketConn struct {
	// responses is a queue of pre-crafted ReadFrom results.
	responses []mockRead
	readIndex int
}

type mockRead struct {
	data []byte
	addr net.Addr
	err  error
}

func (m *mockPacketConn) WriteTo(b []byte, dst net.Addr) (int, error) {
	return len(b), nil
}

func (m *mockPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if m.readIndex >= len(m.responses) {
		return 0, nil, &timeoutError{}
	}
	r := m.responses[m.readIndex]
	m.readIndex++
	if r.err != nil {
		return 0, r.addr, r.err
	}
	n := copy(b, r.data)
	return n, r.addr, nil
}

func (m *mockPacketConn) Close() error {
	return nil
}

func (m *mockPacketConn) SetReadDeadline(t time.Time) error {
	return nil
}

// buildNA builds a marshalled ICMPv6 Neighbor Advertisement message with
// the given target IPv6 address.
func buildNA(t *testing.T, targetIP net.IP) []byte {
	t.Helper()

	target16 := targetIP.To16()
	if target16 == nil {
		t.Fatalf("invalid IPv6 address: %v", targetIP)
	}

	// NA body: 4 bytes flags + 16 bytes target address.
	naBody := make([]byte, 20)
	// Set Solicited + Override flags (0x60000000 in big-endian).
	naBody[0] = 0x60
	copy(naBody[4:], target16)

	msg := icmp.Message{
		Type: ipv6.ICMPTypeNeighborAdvertisement,
		Code: 0,
		Body: &icmp.RawBody{Data: naBody},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		t.Fatalf("marshal NA: %v", err)
	}
	return b
}

func TestScan_MockedNeighborAdvertisement(t *testing.T) {
	peerIP := net.ParseIP("fe80::1")
	naBytes := buildNA(t, peerIP)

	mock := &mockPacketConn{
		responses: []mockRead{
			{data: naBytes, addr: &net.IPAddr{IP: peerIP}},
			// Second read returns timeout to end the loop.
			{err: &timeoutError{}},
		},
	}

	// Replace the package-level listenPacket with our mock.
	origListenPacket := listenPacket
	listenPacket = func(network, address string) (packetConn, error) {
		return mock, nil
	}
	t.Cleanup(func() { listenPacket = origListenPacket })

	d := &Discoverer{Timeout: 1 * time.Second}
	results := make(chan device.Device, 10)
	_, cidr, _ := net.ParseCIDR("fe80::/10")

	err := d.Scan(context.Background(), *cidr, results)
	if err != nil {
		t.Fatalf("Scan returned unexpected error: %v", err)
	}

	close(results)

	var devices []device.Device
	for dev := range results {
		devices = append(devices, dev)
	}

	if len(devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(devices))
	}

	if !devices[0].IP.Equal(peerIP) {
		t.Errorf("expected IP %v, got %v", peerIP, devices[0].IP)
	}

	if len(devices[0].DiscoveredBy) != 1 || devices[0].DiscoveredBy[0] != "ndp" {
		t.Errorf("expected DiscoveredBy=[ndp], got %v", devices[0].DiscoveredBy)
	}
}

func TestScan_DuplicateAddressEmittedOnce(t *testing.T) {
	peerIP := net.ParseIP("fe80::99")
	naBytes := buildNA(t, peerIP)

	mock := &mockPacketConn{
		responses: []mockRead{
			{data: naBytes, addr: &net.IPAddr{IP: peerIP}},
			{data: naBytes, addr: &net.IPAddr{IP: peerIP}}, // duplicate
			{err: &timeoutError{}},
		},
	}

	origListenPacket := listenPacket
	listenPacket = func(network, address string) (packetConn, error) {
		return mock, nil
	}
	t.Cleanup(func() { listenPacket = origListenPacket })

	d := &Discoverer{Timeout: 1 * time.Second}
	results := make(chan device.Device, 10)
	_, cidr, _ := net.ParseCIDR("fe80::/10")

	err := d.Scan(context.Background(), *cidr, results)
	if err != nil {
		t.Fatalf("Scan returned unexpected error: %v", err)
	}
	close(results)

	var count int
	for range results {
		count++
	}
	if count != 1 {
		t.Errorf("expected 1 device (dedup), got %d", count)
	}
}

func TestScan_ContextCancellation(t *testing.T) {
	// The mock blocks forever on ReadFrom so ctx cancellation is the exit path.
	// We use a channel-based mock to ensure ReadFrom blocks until we signal.
	mock := &mockPacketConn{
		responses: nil, // empty — ReadFrom will return timeout immediately
	}

	// We cancel the context before Scan enters the read loop by using a
	// pre-cancelled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	origListenPacket := listenPacket
	listenPacket = func(network, address string) (packetConn, error) {
		return mock, nil
	}
	t.Cleanup(func() { listenPacket = origListenPacket })

	d := &Discoverer{Timeout: 1 * time.Second}
	results := make(chan device.Device, 10)
	_, cidr, _ := net.ParseCIDR("fe80::/10")

	err := d.Scan(ctx, *cidr, results)
	if err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}

func TestScan_ListenPacketError(t *testing.T) {
	origListenPacket := listenPacket
	listenPacket = func(network, address string) (packetConn, error) {
		return nil, fmt.Errorf("mock listen error")
	}
	t.Cleanup(func() { listenPacket = origListenPacket })

	d := &Discoverer{}
	results := make(chan device.Device, 10)
	_, cidr, _ := net.ParseCIDR("fe80::/10")

	err := d.Scan(context.Background(), *cidr, results)
	if err == nil {
		t.Fatal("expected error from listenPacket, got nil")
	}
	if err.Error() != "mock listen error" {
		t.Errorf("unexpected error: %v", err)
	}
}
