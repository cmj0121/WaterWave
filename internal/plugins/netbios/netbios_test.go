package netbios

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
	if m.Name != "netbios" {
		t.Errorf("expected Name=netbios, got %q", m.Name)
	}
	if m.Priority != 25 {
		t.Errorf("expected Priority=25, got %d", m.Priority)
	}
}

func TestEncodeName(t *testing.T) {
	encoded := encodeName("*")
	// '*' = 0x2A → 'C'(0x02+'A'), 'K'(0x0A+'A')
	if encoded[0] != 'C' || encoded[1] != 'K' {
		t.Errorf("expected 'CK' for '*', got %c%c", encoded[0], encoded[1])
	}
	// Rest should be encoded spaces: ' ' = 0x20 → 'C','A'
	for i := 2; i < 32; i += 2 {
		if encoded[i] != 'C' || encoded[i+1] != 'A' {
			t.Errorf("position %d: expected 'CA' for space, got %c%c", i, encoded[i], encoded[i+1])
			break
		}
	}
}

func TestBuildNameQuery(t *testing.T) {
	query := buildNameQuery()
	if len(query) != 50 {
		t.Fatalf("expected 50 bytes, got %d", len(query))
	}
	// Transaction ID.
	if binary.BigEndian.Uint16(query[0:2]) != 1 {
		t.Error("wrong transaction ID")
	}
	// Questions count.
	if binary.BigEndian.Uint16(query[4:6]) != 1 {
		t.Error("wrong question count")
	}
	// Type: NBSTAT.
	if binary.BigEndian.Uint16(query[46:48]) != 0x0021 {
		t.Error("wrong query type")
	}
}

// buildMockResponse creates a mock NBNS response with given names.
func buildMockResponse(names []nbnsEntry) []byte {
	// Header (12 bytes).
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], 0x0001)  // txn ID
	binary.BigEndian.PutUint16(header[2:4], 0x8400)  // response flags
	binary.BigEndian.PutUint16(header[6:8], 1)        // answer count

	// Question name (same as query): length byte + 32 encoded bytes + null.
	qname := make([]byte, 34)
	qname[0] = 32
	encoded := encodeName("*")
	copy(qname[1:33], encoded)
	qname[33] = 0

	// Type + Class + TTL + Data length.
	meta := make([]byte, 10)
	binary.BigEndian.PutUint16(meta[0:2], 0x0021) // NBSTAT
	binary.BigEndian.PutUint16(meta[2:4], 0x0001) // IN
	binary.BigEndian.PutUint32(meta[4:8], 0)       // TTL
	dataLen := 1 + len(names)*18
	binary.BigEndian.PutUint16(meta[8:10], uint16(dataLen))

	// Name entries.
	data := []byte{byte(len(names))}
	for _, n := range names {
		entry := make([]byte, 18)
		padded := make([]byte, 15)
		for i := range padded {
			padded[i] = ' '
		}
		copy(padded, []byte(n.name))
		copy(entry[0:15], padded)
		entry[15] = n.nameType
		var flags uint16
		if n.group {
			flags = 0x8000
		}
		binary.BigEndian.PutUint16(entry[16:18], flags)
		data = append(data, entry...)
	}

	var pkt []byte
	pkt = append(pkt, header...)
	pkt = append(pkt, qname...)
	pkt = append(pkt, meta...)
	pkt = append(pkt, data...)
	return pkt
}

func TestParseNameResponse(t *testing.T) {
	resp := buildMockResponse([]nbnsEntry{
		{name: "MYPC", nameType: 0x00, group: false},
		{name: "WORKGROUP", nameType: 0x00, group: true},
		{name: "MYPC", nameType: 0x20, group: false}, // file server
	})

	entries := parseNameResponse(resp)
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}

	if entries[0].name[:4] != "MYPC" {
		t.Errorf("expected MYPC, got %q", entries[0].name)
	}
	if entries[0].nameType != 0x00 || entries[0].group {
		t.Error("first entry should be unique name type 0x00")
	}
	if entries[1].name[:9] != "WORKGROUP" {
		t.Errorf("expected WORKGROUP, got %q", entries[1].name)
	}
	if !entries[1].group {
		t.Error("second entry should be group")
	}
}

func TestDetectWithMockServer(t *testing.T) {
	// Start a UDP server that responds with a mock NBNS response.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()

	addr := pc.LocalAddr().(*net.UDPAddr)

	resp := buildMockResponse([]nbnsEntry{
		{name: "TESTPC", nameType: 0x00, group: false},
		{name: "MYWORKGRP", nameType: 0x00, group: true},
	})

	go func() {
		buf := make([]byte, 256)
		n, remote, err := pc.ReadFrom(buf)
		if err != nil || n == 0 {
			return
		}
		_, _ = pc.WriteTo(resp, remote)
	}()

	// Override dialUDP to connect to our mock server.
	origDial := dialUDP
	defer func() { dialUDP = origDial }()
	dialUDP = func(_ context.Context, _ string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("udp4", addr.String(), timeout)
	}

	det := &Detector{Timeout: 2 * time.Second}
	dev := &device.Device{IP: net.IPv4(127, 0, 0, 1)}

	if err := det.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}

	if dev.Extras["netbios.name"] != "TESTPC" {
		t.Errorf("expected netbios.name=TESTPC, got %v", dev.Extras["netbios.name"])
	}
	if dev.Extras["netbios.workgroup"] != "MYWORKGRP" {
		t.Errorf("expected netbios.workgroup=MYWORKGRP, got %v", dev.Extras["netbios.workgroup"])
	}

	found := false
	for _, h := range dev.Hostnames {
		if h == "TESTPC" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected TESTPC in hostnames, got %v", dev.Hostnames)
	}
}

func TestDetectUnreachable(t *testing.T) {
	// Override to simulate connection failure.
	origDial := dialUDP
	defer func() { dialUDP = origDial }()
	dialUDP = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return nil, net.ErrClosed
	}

	det := &Detector{Timeout: 100 * time.Millisecond}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 99)}

	err := det.Detect(context.Background(), dev)
	if err != nil {
		t.Errorf("unreachable should return nil error, got %v", err)
	}
}
