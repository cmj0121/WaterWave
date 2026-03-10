package lldp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/xrspace/waterwave/internal/device"
)

// --- mock implementations ---

type mockHandle struct {
	closed bool
}

func (m *mockHandle) Close() { m.closed = true }

type mockPacketSource struct {
	ch chan gopacket.Packet
}

func (m *mockPacketSource) Packets() chan gopacket.Packet { return m.ch }

func fakeIface() *net.Interface {
	return &net.Interface{
		Index:        1,
		MTU:          1500,
		Name:         "mock0",
		HardwareAddr: net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01},
		Flags:        net.FlagUp | net.FlagBroadcast,
	}
}

// buildLLDPPacket creates a gopacket.Packet containing an LLDP frame with the
// given chassis MAC, management IP, system name, port ID, and system description.
//
// gopacket's LLDP serializer only writes the mandatory TLVs (chassis, port, TTL)
// plus an End-of-LLDPDU marker. To include optional TLVs (system name, system
// description, management address) we build the LLDP payload by hand and
// attach it to the Ethernet frame via gopacket.Payload.
func buildLLDPPacket(chassisMAC net.HardwareAddr, mgmtIP net.IP, sysName, portID, sysDesc string) gopacket.Packet {
	// Build LLDP TLV payload manually.
	var payload []byte

	// Chassis ID TLV (type 1): subtype byte + ID.
	chassisVal := append([]byte{byte(layers.LLDPChassisIDSubTypeMACAddr)}, chassisMAC...)
	payload = append(payload, encodeTLV(1, chassisVal)...)

	// Port ID TLV (type 2): subtype byte + ID.
	portVal := append([]byte{byte(layers.LLDPPortIDSubtypeIfaceName)}, []byte(portID)...)
	payload = append(payload, encodeTLV(2, portVal)...)

	// TTL TLV (type 3).
	payload = append(payload, encodeTLV(3, []byte{0, 120})...)

	// System Name TLV (type 5).
	if sysName != "" {
		payload = append(payload, encodeTLV(5, []byte(sysName))...)
	}

	// System Description TLV (type 6).
	if sysDesc != "" {
		payload = append(payload, encodeTLV(6, []byte(sysDesc))...)
	}

	// Management Address TLV (type 8).
	if mgmtIP != nil {
		if ip4 := mgmtIP.To4(); ip4 != nil {
			addrBody := []byte{5, 1} // addr string len (subtype+4), subtype IPv4
			addrBody = append(addrBody, ip4...)
			addrBody = append(addrBody, 2, 0, 0, 0, 1, 0) // ifIndex, iface num, OID len
			payload = append(payload, encodeTLV(8, addrBody)...)
		}
	}

	// End of LLDPDU (type 0, length 0).
	payload = append(payload, 0x00, 0x00)

	// Serialize Ethernet header with LLDP payload.
	eth := layers.Ethernet{
		SrcMAC:       chassisMAC,
		DstMAC:       net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e},
		EthernetType: layers.EthernetTypeLinkLayerDiscovery,
	}
	gpPayload := gopacket.Payload(payload)

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{}, &eth, &gpPayload); err != nil {
		panic("failed to serialize LLDP packet: " + err.Error())
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// encodeTLV encodes an LLDP TLV (type + value) as raw bytes.
// Type is 7 bits, length is 9 bits, packed into 2 bytes.
func encodeTLV(tlvType byte, value []byte) []byte {
	length := len(value)
	header := uint16(tlvType)<<9 | uint16(length&0x1FF)
	return append([]byte{byte(header >> 8), byte(header)}, value...)
}

// --- tests ---

func TestMetadata(t *testing.T) {
	d := &Discoverer{}
	meta := d.Metadata()
	if meta.Name != "lldp" {
		t.Fatalf("expected name 'lldp', got %q", meta.Name)
	}
	if meta.Priority != 20 {
		t.Fatalf("expected priority 20, got %d", meta.Priority)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "none" {
		t.Fatalf("expected requires [none], got %v", meta.Requires)
	}
	if len(meta.Provides) < 2 {
		t.Fatalf("expected provides to include ip and hostname, got %v", meta.Provides)
	}
}

func TestScanNilInterface(t *testing.T) {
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

func TestScanWithMockLLDP(t *testing.T) {
	pktCh := make(chan gopacket.Packet, 10)
	mh := &mockHandle{}
	ms := &mockPacketSource{ch: pktCh}

	d := &Discoverer{
		Timeout: 500 * time.Millisecond,
		Iface:   fakeIface(),
		openHandle: func(_ string, _ time.Duration) (handleCloser, packetSource, error) {
			return mh, ms, nil
		},
	}

	subnet := net.IPNet{
		IP:   net.IP{192, 168, 1, 0},
		Mask: net.CIDRMask(24, 32),
	}

	chassisMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	mgmtIP := net.IP{10, 0, 0, 1}
	sysName := "switch01.lab"
	portIDStr := "GigabitEthernet0/1"
	sysDesc := "Cisco IOS Software"

	results := make(chan device.Device, 10)

	go func() {
		time.Sleep(20 * time.Millisecond)
		pktCh <- buildLLDPPacket(chassisMAC, mgmtIP, sysName, portIDStr, sysDesc)
	}()

	err := d.Scan(context.Background(), subnet, results)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !mh.closed {
		t.Fatal("expected handle to be closed")
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	dev := <-results
	if !dev.IP.Equal(mgmtIP) {
		t.Fatalf("expected IP %v, got %v", mgmtIP, dev.IP)
	}
	if dev.MAC.String() != chassisMAC.String() {
		t.Fatalf("expected MAC %v, got %v", chassisMAC, dev.MAC)
	}
	if len(dev.Hostnames) != 1 || dev.Hostnames[0] != sysName {
		t.Fatalf("expected hostname %q, got %v", sysName, dev.Hostnames)
	}
	if len(dev.DiscoveredBy) != 1 || dev.DiscoveredBy[0] != "lldp" {
		t.Fatalf("expected DiscoveredBy [lldp], got %v", dev.DiscoveredBy)
	}
	if !dev.HasExtra("port_id") {
		t.Fatal("expected port_id extra")
	}
	if !dev.HasExtra("sys_description") {
		t.Fatal("expected sys_description extra")
	}
}

func TestScanDeduplicatesByIP(t *testing.T) {
	pktCh := make(chan gopacket.Packet, 10)
	mh := &mockHandle{}
	ms := &mockPacketSource{ch: pktCh}

	d := &Discoverer{
		Timeout: 500 * time.Millisecond,
		Iface:   fakeIface(),
		openHandle: func(_ string, _ time.Duration) (handleCloser, packetSource, error) {
			return mh, ms, nil
		},
	}

	subnet := net.IPNet{
		IP:   net.IP{10, 0, 0, 0},
		Mask: net.CIDRMask(24, 32),
	}

	chassisMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	mgmtIP := net.IP{10, 0, 0, 5}

	results := make(chan device.Device, 10)

	go func() {
		time.Sleep(20 * time.Millisecond)
		// Send the same device twice.
		pktCh <- buildLLDPPacket(chassisMAC, mgmtIP, "sw1", "eth0", "")
		pktCh <- buildLLDPPacket(chassisMAC, mgmtIP, "sw1", "eth0", "")
	}()

	err := d.Scan(context.Background(), subnet, results)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 deduplicated result, got %d", len(results))
	}
}

func TestScanTimeout(t *testing.T) {
	pktCh := make(chan gopacket.Packet, 10)
	mh := &mockHandle{}
	ms := &mockPacketSource{ch: pktCh}

	d := &Discoverer{
		Timeout: 200 * time.Millisecond,
		Iface:   fakeIface(),
		openHandle: func(_ string, _ time.Duration) (handleCloser, packetSource, error) {
			return mh, ms, nil
		},
	}

	subnet := net.IPNet{
		IP:   net.IP{192, 168, 1, 0},
		Mask: net.CIDRMask(24, 32),
	}

	results := make(chan device.Device, 10)
	start := time.Now()

	err := d.Scan(context.Background(), subnet, results)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}
	if elapsed > 1*time.Second {
		t.Fatalf("scan took too long: %v", elapsed)
	}
	if !mh.closed {
		t.Fatal("expected handle to be closed")
	}
}

func TestScanContextCancellation(t *testing.T) {
	pktCh := make(chan gopacket.Packet, 10)
	mh := &mockHandle{}
	ms := &mockPacketSource{ch: pktCh}

	d := &Discoverer{
		Timeout: 5 * time.Second,
		Iface:   fakeIface(),
		openHandle: func(_ string, _ time.Duration) (handleCloser, packetSource, error) {
			return mh, ms, nil
		},
	}

	subnet := net.IPNet{
		IP:   net.IP{192, 168, 1, 0},
		Mask: net.CIDRMask(24, 32),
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

func TestProcessPacketNoLLDP(t *testing.T) {
	// A non-LLDP packet should return nil.
	eth := layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, &eth)
	pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)

	dev := processPacket(pkt)
	if dev != nil {
		t.Fatal("expected nil for non-LLDP packet")
	}
}

func TestProcessPacketNoMgmtAddress(t *testing.T) {
	// LLDP packet without management address should return nil.
	chassisMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03}
	pkt := buildLLDPPacket(chassisMAC, nil, "noip-switch", "eth0", "")

	dev := processPacket(pkt)
	if dev != nil {
		t.Fatal("expected nil for LLDP packet without management address")
	}
}
