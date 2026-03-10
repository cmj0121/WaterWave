package llmnr

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Detector{}
	m := d.Metadata()
	if m.Name != "llmnr" {
		t.Errorf("expected Name=llmnr, got %q", m.Name)
	}
	if m.Priority != 26 {
		t.Errorf("expected Priority=26, got %d", m.Priority)
	}
	if len(m.Requires) != 1 || m.Requires[0] != "ip" {
		t.Errorf("expected Requires=[ip], got %v", m.Requires)
	}
	if len(m.Provides) != 1 || m.Provides[0] != "hostname" {
		t.Errorf("expected Provides=[hostname], got %v", m.Provides)
	}
}

func TestDetectWithResponse(t *testing.T) {
	resp := buildMockPTRResponse(0x1234, "DESKTOP-ABC")

	origDial := dialFunc
	defer func() { dialFunc = origDial }()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()

	addr := pc.LocalAddr().(*net.UDPAddr)

	go func() {
		buf := make([]byte, 512)
		n, remote, err := pc.ReadFrom(buf)
		if err != nil || n == 0 {
			return
		}
		// Use the transaction ID from the incoming query.
		txID := binary.BigEndian.Uint16(buf[0:2])
		r := buildMockPTRResponse(txID, "DESKTOP-ABC")
		_, _ = pc.WriteTo(r, remote)
	}()

	dialFunc = func(_ context.Context, _ string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("udp4", addr.String(), timeout)
	}

	_ = resp // used indirectly via buildMockPTRResponse above

	det := &Detector{Timeout: 2 * time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 100)}

	if err := det.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}

	if dev.Extras["llmnr.name"] != "DESKTOP-ABC" {
		t.Errorf("expected llmnr.name=DESKTOP-ABC, got %v", dev.Extras["llmnr.name"])
	}

	found := false
	for _, h := range dev.Hostnames {
		if h == "DESKTOP-ABC" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected DESKTOP-ABC in hostnames, got %v", dev.Hostnames)
	}
}

func TestDetectNoResponse(t *testing.T) {
	origDial := dialFunc
	defer func() { dialFunc = origDial }()

	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return nil, net.ErrClosed
	}

	det := &Detector{Timeout: 100 * time.Millisecond}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 99)}

	err := det.Detect(context.Background(), dev)
	if err != nil {
		t.Errorf("unreachable should return nil error, got %v", err)
	}

	if len(dev.Hostnames) != 0 {
		t.Errorf("expected no hostnames, got %v", dev.Hostnames)
	}
}

func TestDetectNilIP(t *testing.T) {
	det := &Detector{Timeout: 100 * time.Millisecond}
	dev := &device.Device{}

	err := det.Detect(context.Background(), dev)
	if err != nil {
		t.Errorf("nil IP should return nil error, got %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	origDial := dialFunc
	defer func() { dialFunc = origDial }()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()

	addr := pc.LocalAddr().(*net.UDPAddr)

	go func() {
		buf := make([]byte, 512)
		n, remote, err := pc.ReadFrom(buf)
		if err != nil || n == 0 {
			return
		}
		txID := binary.BigEndian.Uint16(buf[0:2])
		r := buildMockPTRResponse(txID, "NEW-HOST")
		_, _ = pc.WriteTo(r, remote)
	}()

	dialFunc = func(_ context.Context, _ string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("udp4", addr.String(), timeout)
	}

	det := &Detector{Timeout: 2 * time.Second}
	dev := &device.Device{
		IP: net.IPv4(192, 168, 1, 50),
		Extras: map[string]any{
			"llmnr.name": "EXISTING-HOST",
		},
	}

	if err := det.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}

	if dev.Extras["llmnr.name"] != "EXISTING-HOST" {
		t.Errorf("expected llmnr.name=EXISTING-HOST, got %v", dev.Extras["llmnr.name"])
	}
}

func TestBuildQuery(t *testing.T) {
	ip := net.IPv4(192, 168, 1, 100)
	query := buildQuery(0xABCD, ip)

	// Check header.
	if binary.BigEndian.Uint16(query[0:2]) != 0xABCD {
		t.Error("wrong transaction ID")
	}
	if binary.BigEndian.Uint16(query[2:4]) != 0x0000 {
		t.Error("flags should be 0x0000")
	}
	if binary.BigEndian.Uint16(query[4:6]) != 1 {
		t.Error("question count should be 1")
	}
	if binary.BigEndian.Uint16(query[6:8]) != 0 {
		t.Error("answer count should be 0")
	}
	if binary.BigEndian.Uint16(query[8:10]) != 0 {
		t.Error("authority count should be 0")
	}
	if binary.BigEndian.Uint16(query[10:12]) != 0 {
		t.Error("additional count should be 0")
	}

	// Verify question section contains the reverse name.
	// For 192.168.1.100: "100.1.168.192.in-addr.arpa"
	expected := encodeReverseName(ip)
	qStart := 12
	qEnd := qStart + len(expected)
	if qEnd > len(query) {
		t.Fatalf("query too short for question name")
	}

	for i, b := range expected {
		if query[qStart+i] != b {
			t.Errorf("name byte %d: expected 0x%02x, got 0x%02x", i, b, query[qStart+i])
			break
		}
	}

	// Type PTR (12) and Class IN (1) follow the name.
	typeOffset := qEnd
	if typeOffset+4 > len(query) {
		t.Fatalf("query too short for type/class")
	}
	if binary.BigEndian.Uint16(query[typeOffset:typeOffset+2]) != 12 {
		t.Error("expected query type PTR (12)")
	}
	if binary.BigEndian.Uint16(query[typeOffset+2:typeOffset+4]) != 1 {
		t.Error("expected query class IN (1)")
	}
}

func TestEncodeReverseName(t *testing.T) {
	ip := net.IPv4(192, 168, 1, 1)
	encoded := encodeReverseName(ip)

	// Expected: [1]"1" [1]"1" [3]"168" [3]"192" [7]"in-addr" [4]"arpa" [0]
	expected := []byte{
		1, '1',
		1, '1',
		3, '1', '6', '8',
		3, '1', '9', '2',
		7, 'i', 'n', '-', 'a', 'd', 'd', 'r',
		4, 'a', 'r', 'p', 'a',
		0,
	}

	if len(encoded) != len(expected) {
		t.Fatalf("expected length %d, got %d", len(expected), len(encoded))
	}
	for i := range expected {
		if encoded[i] != expected[i] {
			t.Errorf("byte %d: expected 0x%02x, got 0x%02x", i, expected[i], encoded[i])
		}
	}
}

func TestParseResponse(t *testing.T) {
	resp := buildMockPTRResponse(0x1234, "MYHOST")
	name := parseResponse(resp)
	if name != "MYHOST" {
		t.Errorf("expected MYHOST, got %q", name)
	}
}

func TestParseResponseEmpty(t *testing.T) {
	// Too-short packet.
	name := parseResponse([]byte{0, 1, 2})
	if name != "" {
		t.Errorf("expected empty, got %q", name)
	}
}

// buildMockPTRResponse creates a mock LLMNR PTR response packet containing
// the given hostname as the answer.
func buildMockPTRResponse(txID uint16, hostname string) []byte {
	var pkt []byte

	// Header.
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], txID)
	binary.BigEndian.PutUint16(header[2:4], 0x8000) // QR=1, response
	binary.BigEndian.PutUint16(header[4:6], 1)       // questions: 1
	binary.BigEndian.PutUint16(header[6:8], 1)       // answers: 1
	pkt = append(pkt, header...)

	// Question section: reverse name for 192.168.1.100.
	qname := encodeReverseName(net.IPv4(192, 168, 1, 100))
	pkt = append(pkt, qname...)
	qtype := make([]byte, 4)
	binary.BigEndian.PutUint16(qtype[0:2], 12) // PTR
	binary.BigEndian.PutUint16(qtype[2:4], 1)  // IN
	pkt = append(pkt, qtype...)

	// Answer section.
	// Name: compression pointer to question name at offset 12.
	pkt = append(pkt, 0xC0, 12)

	// Type PTR, Class IN, TTL 0.
	answerMeta := make([]byte, 8)
	binary.BigEndian.PutUint16(answerMeta[0:2], 12) // PTR
	binary.BigEndian.PutUint16(answerMeta[2:4], 1)  // IN
	binary.BigEndian.PutUint32(answerMeta[4:8], 0)   // TTL
	pkt = append(pkt, answerMeta...)

	// RDATA: the hostname as a DNS name (single label).
	rdata := []byte{byte(len(hostname))}
	rdata = append(rdata, []byte(hostname)...)
	rdata = append(rdata, 0) // null terminator

	rdLen := make([]byte, 2)
	binary.BigEndian.PutUint16(rdLen, uint16(len(rdata)))
	pkt = append(pkt, rdLen...)
	pkt = append(pkt, rdata...)

	return pkt
}
