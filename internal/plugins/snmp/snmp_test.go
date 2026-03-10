package snmp

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Detector{}
	m := d.Metadata()
	if m.Name != "snmp" {
		t.Errorf("expected Name=snmp, got %q", m.Name)
	}
	if m.Priority != 30 {
		t.Errorf("expected Priority=30, got %d", m.Priority)
	}
	if len(m.Requires) != 1 || m.Requires[0] != "ip" {
		t.Errorf("expected Requires=[ip], got %v", m.Requires)
	}
	if len(m.Provides) != 1 || m.Provides[0] != "hostname" {
		t.Errorf("expected Provides=[hostname], got %v", m.Provides)
	}
}

// buildMockSNMPResponse builds a minimal SNMPv2c GetResponse packet with
// the given sysName and sysDescr values for request ID 1.
func buildMockSNMPResponse(sysName, sysDescr string) []byte {
	// Build varbinds.
	vb1 := encodeSequence(append(encodeOID(oidSysName), encodeOctetString(sysName)...))
	vb2 := encodeSequence(append(encodeOID(oidSysDescr), encodeOctetString(sysDescr)...))
	vbList := encodeSequence(append(vb1, vb2...))

	// PDU body: request-id, error-status, error-index, varbind-list.
	var pduBody []byte
	pduBody = append(pduBody, encodeInteger(1)...)
	pduBody = append(pduBody, encodeInteger(0)...)
	pduBody = append(pduBody, encodeInteger(0)...)
	pduBody = append(pduBody, vbList...)

	// GetResponse PDU (tag 0xa2).
	pdu := []byte{0xa2}
	pdu = append(pdu, encodeLength(len(pduBody))...)
	pdu = append(pdu, pduBody...)

	// Top-level message.
	var msgBody []byte
	msgBody = append(msgBody, encodeInteger(1)...)
	msgBody = append(msgBody, encodeOctetString("public")...)
	msgBody = append(msgBody, pdu...)

	return encodeSequence(msgBody)
}

func TestDetectWithResponse(t *testing.T) {
	resp := buildMockSNMPResponse("router-01", "Cisco IOS")

	// Start mock UDP server.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()

	addr := pc.LocalAddr().(*net.UDPAddr)

	go func() {
		buf := make([]byte, 4096)
		n, remote, err := pc.ReadFrom(buf)
		if err != nil || n == 0 {
			return
		}
		_, _ = pc.WriteTo(resp, remote)
	}()

	origDial := dialFunc
	defer func() { dialFunc = origDial }()
	dialFunc = func(_ context.Context, _ string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("udp4", addr.String(), timeout)
	}

	det := &Detector{Timeout: 2 * time.Second}
	dev := &device.Device{IP: net.IPv4(127, 0, 0, 1)}

	if err := det.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}

	if dev.Extras["snmp.sysname"] != "router-01" {
		t.Errorf("expected snmp.sysname=router-01, got %v", dev.Extras["snmp.sysname"])
	}
	if dev.Extras["snmp.sysdescr"] != "Cisco IOS" {
		t.Errorf("expected snmp.sysdescr=Cisco IOS, got %v", dev.Extras["snmp.sysdescr"])
	}

	found := false
	for _, h := range dev.Hostnames {
		if h == "router-01" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected router-01 in hostnames, got %v", dev.Hostnames)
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
	det := &Detector{}
	dev := &device.Device{}

	err := det.Detect(context.Background(), dev)
	if err != nil {
		t.Errorf("nil IP should return nil error, got %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	det := &Detector{}
	dev := &device.Device{
		IP:     net.IPv4(10, 0, 0, 1),
		Extras: map[string]any{"snmp.sysname": "already-set"},
	}

	// dialFunc should never be called since we skip early.
	origDial := dialFunc
	defer func() { dialFunc = origDial }()
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		t.Fatal("dialFunc should not be called when sysname already set")
		return nil, nil
	}

	err := det.Detect(context.Background(), dev)
	if err != nil {
		t.Errorf("expected nil error, got %v", err)
	}
	if dev.Extras["snmp.sysname"] != "already-set" {
		t.Errorf("expected snmp.sysname=already-set, got %v", dev.Extras["snmp.sysname"])
	}
}

func TestEncodeOID(t *testing.T) {
	tests := []struct {
		name     string
		oid      []int
		expected []byte
	}{
		{
			name:     "sysName",
			oid:      []int{1, 3, 6, 1, 2, 1, 1, 5, 0},
			expected: []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00},
		},
		{
			name:     "sysDescr",
			oid:      []int{1, 3, 6, 1, 2, 1, 1, 1, 0},
			expected: []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := encodeOID(tt.oid)
			if !bytes.Equal(got, tt.expected) {
				t.Errorf("encodeOID(%v) = %x, want %x", tt.oid, got, tt.expected)
			}
		})
	}
}

func TestBuildGetRequest(t *testing.T) {
	pkt := buildGetRequest("public", 1, oidSysName, oidSysDescr)

	// Top level must be a SEQUENCE (tag 0x30).
	if pkt[0] != 0x30 {
		t.Fatalf("expected SEQUENCE tag 0x30, got 0x%02x", pkt[0])
	}

	// Parse top-level SEQUENCE.
	tag, body, _ := decodeTLV(pkt, 0)
	if tag != 0x30 {
		t.Fatalf("expected tag 0x30, got 0x%02x", tag)
	}

	// First element: version INTEGER = 1.
	vTag, vBody, off := decodeTLV(body, 0)
	if vTag != 0x02 {
		t.Fatalf("expected INTEGER tag for version, got 0x%02x", vTag)
	}
	if len(vBody) != 1 || vBody[0] != 1 {
		t.Errorf("expected version 1, got %v", vBody)
	}

	// Second element: community OCTET STRING = "public".
	cTag, cBody, off := decodeTLV(body, off)
	if cTag != 0x04 {
		t.Fatalf("expected OCTET STRING tag for community, got 0x%02x", cTag)
	}
	if string(cBody) != "public" {
		t.Errorf("expected community 'public', got %q", string(cBody))
	}

	// Third element: GetRequest PDU (tag 0xa0).
	pduTag, pduBody, _ := decodeTLV(body, off)
	if pduTag != 0xa0 {
		t.Fatalf("expected GetRequest tag 0xa0, got 0x%02x", pduTag)
	}

	// Inside PDU: request-id, error-status, error-index, varbind-list.
	_, _, poff := decodeTLV(pduBody, 0)  // request-id
	_, _, poff = decodeTLV(pduBody, poff) // error-status
	_, _, poff = decodeTLV(pduBody, poff) // error-index

	// Varbind list.
	vblTag, vblBody, _ := decodeTLV(pduBody, poff)
	if vblTag != 0x30 {
		t.Fatalf("expected SEQUENCE for varbind list, got 0x%02x", vblTag)
	}

	// First varbind: sysName OID.
	vb1Tag, vb1Body, vbOff := decodeTLV(vblBody, 0)
	if vb1Tag != 0x30 {
		t.Fatalf("expected SEQUENCE for first varbind, got 0x%02x", vb1Tag)
	}
	oid1Tag, oid1Body, _ := decodeTLV(vb1Body, 0)
	if oid1Tag != 0x06 {
		t.Fatalf("expected OID tag, got 0x%02x", oid1Tag)
	}
	parsedOID1 := decodeOID(oid1Body)
	expectedOID1 := []int{1, 3, 6, 1, 2, 1, 1, 5, 0}
	if len(parsedOID1) != len(expectedOID1) {
		t.Fatalf("OID1 length mismatch: got %v", parsedOID1)
	}
	for i := range expectedOID1 {
		if parsedOID1[i] != expectedOID1[i] {
			t.Errorf("OID1[%d] = %d, want %d", i, parsedOID1[i], expectedOID1[i])
		}
	}

	// Second varbind: sysDescr OID.
	vb2Tag, vb2Body, _ := decodeTLV(vblBody, vbOff)
	if vb2Tag != 0x30 {
		t.Fatalf("expected SEQUENCE for second varbind, got 0x%02x", vb2Tag)
	}
	oid2Tag, oid2Body, _ := decodeTLV(vb2Body, 0)
	if oid2Tag != 0x06 {
		t.Fatalf("expected OID tag, got 0x%02x", oid2Tag)
	}
	parsedOID2 := decodeOID(oid2Body)
	expectedOID2 := []int{1, 3, 6, 1, 2, 1, 1, 1, 0}
	if len(parsedOID2) != len(expectedOID2) {
		t.Fatalf("OID2 length mismatch: got %v", parsedOID2)
	}
	for i := range expectedOID2 {
		if parsedOID2[i] != expectedOID2[i] {
			t.Errorf("OID2[%d] = %d, want %d", i, parsedOID2[i], expectedOID2[i])
		}
	}
}
