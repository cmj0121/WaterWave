package arp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/xrspace/echo/internal/device"
)

// --- mock implementations ---

type mockHandle struct {
	written [][]byte
	closed  bool
}

func (m *mockHandle) WritePacketData(data []byte) error {
	cp := make([]byte, len(data))
	copy(cp, data)
	m.written = append(m.written, cp)
	return nil
}

func (m *mockHandle) SetBPFFilter(_ string) error { return nil }
func (m *mockHandle) LinkType() layers.LinkType    { return layers.LinkTypeEthernet }
func (m *mockHandle) Close()                       { m.closed = true }

type mockPacketSource struct {
	ch chan gopacket.Packet
}

func (m *mockPacketSource) Packets() chan gopacket.Packet { return m.ch }

// buildARPReply creates a gopacket.Packet containing an ARP reply from the given IP/MAC.
func buildARPReply(srcIP net.IP, srcMAC net.HardwareAddr) gopacket.Packet {
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arpLayer := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPReply,
		SourceHwAddress:   srcMAC,
		SourceProtAddress: srcIP.To4(),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    net.IP{192, 168, 1, 1}.To4(),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	_ = gopacket.SerializeLayers(buf, opts, &eth, &arpLayer)

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// fakeIface returns a *net.Interface suitable for tests. Since engine.IPv4
// calls iface.Addrs() which hits the OS, we provide a factory that bypasses
// that call entirely.
func fakeIface() *net.Interface {
	return &net.Interface{
		Index:        1,
		MTU:          1500,
		Name:         "mock0",
		HardwareAddr: net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01},
		Flags:        net.FlagUp | net.FlagBroadcast,
	}
}

// --- tests ---

func TestMetadata(t *testing.T) {
	d := &Discoverer{}
	meta := d.Metadata()
	if meta.Name != "arp" {
		t.Fatalf("expected name 'arp', got %q", meta.Name)
	}
	if meta.Priority != 10 {
		t.Fatalf("expected priority 10, got %d", meta.Priority)
	}
}

func TestScan_NilInterface(t *testing.T) {
	d := &Discoverer{Iface: nil}
	subnet := net.IPNet{
		IP:   net.IP{192, 168, 1, 0},
		Mask: net.CIDRMask(24, 32),
	}
	err := d.Scan(context.Background(), subnet, make(chan device.Device, 1))
	if err == nil {
		t.Fatal("expected error for nil interface")
	}
}

func TestScan_MockReplies(t *testing.T) {
	pktCh := make(chan gopacket.Packet, 10)
	mh := &mockHandle{}
	ms := &mockPacketSource{ch: pktCh}

	d := &Discoverer{
		Timeout: 500 * time.Millisecond,
		Iface:   fakeIface(),
		srcIP:   net.IP{192, 168, 1, 1},
		handleFactory: func(_ string, _ time.Duration) (PacketHandle, PacketSource, error) {
			return mh, ms, nil
		},
	}

	// Use a /30 subnet so only 2 hosts: .1 and .2
	subnet := net.IPNet{
		IP:   net.IP{192, 168, 1, 0},
		Mask: net.CIDRMask(30, 32),
	}

	replyMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	replyIP := net.IP{192, 168, 1, 1}

	results := make(chan device.Device, 10)

	// Inject a reply packet shortly after Scan starts.
	go func() {
		// Small delay to let Scan set up the reader.
		time.Sleep(20 * time.Millisecond)
		pktCh <- buildARPReply(replyIP, replyMAC)
	}()

	err := d.Scan(context.Background(), subnet, results)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if mh.closed != true {
		t.Fatal("expected handle to be closed")
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	dev := <-results
	if !dev.IP.Equal(replyIP) {
		t.Fatalf("expected IP %v, got %v", replyIP, dev.IP)
	}
	if dev.MAC.String() != replyMAC.String() {
		t.Fatalf("expected MAC %v, got %v", replyMAC, dev.MAC)
	}
	if len(dev.DiscoveredBy) != 1 || dev.DiscoveredBy[0] != "arp" {
		t.Fatalf("expected DiscoveredBy [arp], got %v", dev.DiscoveredBy)
	}
}

func TestScan_ContextCancellation(t *testing.T) {
	pktCh := make(chan gopacket.Packet, 10)
	mh := &mockHandle{}
	ms := &mockPacketSource{ch: pktCh}

	d := &Discoverer{
		Timeout: 5 * time.Second, // long timeout — we cancel early
		Iface:   fakeIface(),
		srcIP:   net.IP{192, 168, 1, 1},
		handleFactory: func(_ string, _ time.Duration) (PacketHandle, PacketSource, error) {
			return mh, ms, nil
		},
	}

	subnet := net.IPNet{
		IP:   net.IP{192, 168, 1, 0},
		Mask: net.CIDRMask(30, 32),
	}

	ctx, cancel := context.WithCancel(context.Background())
	results := make(chan device.Device, 10)

	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	err := d.Scan(ctx, subnet, results)
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if !mh.closed {
		t.Fatal("expected handle to be closed after cancellation")
	}
}
