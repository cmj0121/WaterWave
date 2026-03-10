package smb

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/xrspace/waterwave/internal/device"
)

// mockConn implements net.Conn for testing. It supports multiple write/read
// cycles: each Write increments the cycle counter, and each Read returns the
// data for the current cycle.
type mockConn struct {
	responses [][]byte // response data per cycle
	cycle     int      // current response index
	readBuf   []byte   // remaining data in current cycle
	closed    bool
}

func (c *mockConn) Write(b []byte) (int, error) {
	// Advance to next response on each write (except the first).
	if c.cycle > 0 || c.readBuf == nil {
		if c.cycle < len(c.responses) {
			c.readBuf = c.responses[c.cycle]
			c.cycle++
		}
	}
	return len(b), nil
}

func (c *mockConn) Read(b []byte) (int, error) {
	if len(c.readBuf) == 0 {
		return 0, io.EOF
	}
	n := copy(b, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *mockConn) Close() error                        { c.closed = true; return nil }
func (c *mockConn) LocalAddr() net.Addr                 { return &net.TCPAddr{} }
func (c *mockConn) RemoteAddr() net.Addr                { return &net.TCPAddr{} }
func (c *mockConn) SetDeadline(_ time.Time) error       { return nil }
func (c *mockConn) SetReadDeadline(_ time.Time) error   { return nil }
func (c *mockConn) SetWriteDeadline(_ time.Time) error  { return nil }

// newMockConn creates a mockConn with the given responses for sequential
// write/read cycles.
func newMockConn(responses ...[]byte) *mockConn {
	return &mockConn{responses: responses}
}

// encodeUTF16LE encodes a Go string to UTF-16LE bytes.
func encodeUTF16LE(s string) []byte {
	runes := []rune(s)
	u16 := utf16.Encode(runes)
	b := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	return b
}

// buildMockNTLMSSPChallenge builds an NTLMSSP Type 2 message with the given
// computer name, domain, DNS computer name, and DNS domain.
func buildMockNTLMSSPChallenge(computer, domain, dnsComputer, dnsDomain string) []byte {
	// Build AV_PAIRs
	var avPairs []byte
	addPair := func(id uint16, val string) {
		encoded := encodeUTF16LE(val)
		pair := make([]byte, 4+len(encoded))
		binary.LittleEndian.PutUint16(pair[0:2], id)
		binary.LittleEndian.PutUint16(pair[2:4], uint16(len(encoded)))
		copy(pair[4:], encoded)
		avPairs = append(avPairs, pair...)
	}
	if computer != "" {
		addPair(1, computer) // MsvAvNbComputerName
	}
	if domain != "" {
		addPair(2, domain) // MsvAvNbDomainName
	}
	if dnsComputer != "" {
		addPair(3, dnsComputer) // MsvAvDnsComputerName
	}
	if dnsDomain != "" {
		addPair(4, dnsDomain) // MsvAvDnsDomainName
	}
	// MsvAvEOL
	avPairs = append(avPairs, 0, 0, 0, 0)

	// NTLMSSP challenge message (Type 2)
	// Layout:
	// 0-7:   "NTLMSSP\x00"
	// 8-11:  Type (2)
	// 12-19: Target Name fields (len, maxlen, offset)
	// 20-23: Negotiate Flags
	// 24-31: Server Challenge
	// 32-39: Reserved
	// 40-47: Target Info fields (len, maxlen, offset)
	// 48+:   AV_PAIRS

	targetInfoOffset := uint32(48)

	msg := make([]byte, 48+len(avPairs))
	copy(msg[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(msg[8:12], 2) // Type 2

	// Target Name: empty (offset 48 but zero length)
	binary.LittleEndian.PutUint16(msg[12:14], 0)
	binary.LittleEndian.PutUint16(msg[14:16], 0)
	binary.LittleEndian.PutUint32(msg[16:20], targetInfoOffset)

	// Negotiate Flags
	binary.LittleEndian.PutUint32(msg[20:24], 0x00028233)

	// Server Challenge: 8 bytes, can be anything
	copy(msg[24:32], []byte{1, 2, 3, 4, 5, 6, 7, 8})

	// Target Info
	binary.LittleEndian.PutUint16(msg[40:42], uint16(len(avPairs)))
	binary.LittleEndian.PutUint16(msg[42:44], uint16(len(avPairs)))
	binary.LittleEndian.PutUint32(msg[44:48], targetInfoOffset)

	copy(msg[48:], avPairs)

	return msg
}

// wrapNetBIOS wraps payload with a 4-byte NetBIOS session header.
func wrapNetBIOS(payload []byte) []byte {
	pkt := make([]byte, 4+len(payload))
	pkt[0] = 0x00
	pkt[1] = byte(len(payload) >> 16)
	pkt[2] = byte(len(payload) >> 8)
	pkt[3] = byte(len(payload))
	copy(pkt[4:], payload)
	return pkt
}

// buildMockNegotiateResponse builds a minimal SMB2 negotiate response.
func buildMockNegotiateResponse(dialect uint16) []byte {
	// SMB2 header (64 bytes) + negotiate response body (65 bytes minimum)
	resp := make([]byte, 64+65)

	// SMB2 signature
	copy(resp[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(resp[4:6], 64) // StructureSize

	// Negotiate response body at offset 64
	neg := resp[64:]
	binary.LittleEndian.PutUint16(neg[0:2], 65) // StructureSize
	neg[2] = 1                                    // SecurityMode
	binary.LittleEndian.PutUint16(neg[4:6], dialect)

	// No security blob (offset/length zeroed)

	return resp
}

// buildMockSessionSetupResponse builds an SMB2 session setup response
// containing the given security blob.
func buildMockSessionSetupResponse(secBlob []byte) []byte {
	// SMB2 header (64 bytes) + session setup response body (8 bytes) + secBlob
	bodyLen := 8 + len(secBlob)
	resp := make([]byte, 64+bodyLen)

	// SMB2 signature
	copy(resp[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(resp[4:6], 64)

	// Session setup response at offset 64
	sess := resp[64:]
	binary.LittleEndian.PutUint16(sess[0:2], 9) // StructureSize

	// Security buffer offset (from SMB2 header start) and length
	secOffset := uint16(64 + 8)
	binary.LittleEndian.PutUint16(sess[4:6], secOffset)
	binary.LittleEndian.PutUint16(sess[6:8], uint16(len(secBlob)))

	copy(sess[8:], secBlob)

	return resp
}

func TestMetadata(t *testing.T) {
	d := &Detector{}
	meta := d.Metadata()

	if meta.Name != "smb" {
		t.Errorf("name = %q, want %q", meta.Name, "smb")
	}
	if meta.Priority != 48 {
		t.Errorf("priority = %d, want %d", meta.Priority, 48)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "ip" {
		t.Errorf("requires = %v, want [ip]", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "smb" {
		t.Errorf("provides = %v, want [smb]", meta.Provides)
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
	if dev.Extras != nil {
		t.Error("expected nil Extras for nil IP")
	}
}

func TestDetectAlreadyEnriched(t *testing.T) {
	original := dialFunc
	called := false
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		called = true
		return nil, fmt.Errorf("should not be called")
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"smb.computer": "EXISTING"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
	if called {
		t.Error("dialFunc should not be called when already enriched")
	}
	if dev.Extras["smb.computer"] != "EXISTING" {
		t.Error("should not overwrite existing smb.computer")
	}
}

func TestDetectNoSMB(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
	if dev.Extras != nil {
		t.Error("expected nil Extras when SMB connection fails")
	}
}

func TestDetectWithSMB(t *testing.T) {
	challenge := buildMockNTLMSSPChallenge(
		"FILESERVER",
		"WORKGROUP",
		"fileserver.example.com",
		"example.com",
	)

	negResp := wrapNetBIOS(buildMockNegotiateResponse(0x0210)) // SMB 2.1
	sessResp := wrapNetBIOS(buildMockSessionSetupResponse(challenge))

	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return newMockConn(negResp, sessResp), nil
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 100)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	tests := []struct {
		key  string
		want string
	}{
		{"smb.computer", "FILESERVER"},
		{"smb.domain", "WORKGROUP"},
		{"smb.dns", "fileserver.example.com"},
		{"smb.dnsdomain", "example.com"},
	}

	for _, tt := range tests {
		got, ok := dev.Extras[tt.key]
		if !ok {
			t.Errorf("expected %s in Extras", tt.key)
			continue
		}
		if got != tt.want {
			t.Errorf("%s = %q, want %q", tt.key, got, tt.want)
		}
	}

	// Check hostnames
	expectHostnames := []string{"FILESERVER", "fileserver.example.com"}
	if len(dev.Hostnames) != len(expectHostnames) {
		t.Fatalf("hostnames = %v, want %v", dev.Hostnames, expectHostnames)
	}
	for i, want := range expectHostnames {
		if dev.Hostnames[i] != want {
			t.Errorf("hostname[%d] = %q, want %q", i, dev.Hostnames[i], want)
		}
	}
}

func TestParseNTLMSSPChallenge(t *testing.T) {
	challenge := buildMockNTLMSSPChallenge(
		"DC01",
		"CORP",
		"dc01.corp.local",
		"corp.local",
	)

	info := parseNTLMSSPChallenge(challenge)
	if info == nil {
		t.Fatal("parseNTLMSSPChallenge returned nil")
	}
	if info.ComputerName != "DC01" {
		t.Errorf("ComputerName = %q, want %q", info.ComputerName, "DC01")
	}
	if info.DomainName != "CORP" {
		t.Errorf("DomainName = %q, want %q", info.DomainName, "CORP")
	}
	if info.DNSComputer != "dc01.corp.local" {
		t.Errorf("DNSComputer = %q, want %q", info.DNSComputer, "dc01.corp.local")
	}
	if info.DNSDomain != "corp.local" {
		t.Errorf("DNSDomain = %q, want %q", info.DNSDomain, "corp.local")
	}
}

func TestParseNTLMSSPChallengeTooShort(t *testing.T) {
	info := parseNTLMSSPChallenge([]byte("NTLMSSP\x00\x02\x00"))
	if info != nil {
		t.Error("expected nil for truncated challenge")
	}
}

func TestParseNTLMSSPChallengeWrongType(t *testing.T) {
	msg := make([]byte, 48)
	copy(msg[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(msg[8:12], 3) // Type 3, not 2

	info := parseNTLMSSPChallenge(msg)
	if info != nil {
		t.Error("expected nil for wrong message type")
	}
}

func TestBuildNegotiate(t *testing.T) {
	pkt := buildNegotiate()

	// NetBIOS header
	if pkt[0] != 0x00 {
		t.Errorf("NetBIOS type = 0x%02x, want 0x00", pkt[0])
	}
	nbLen := int(pkt[1])<<16 | int(pkt[2])<<8 | int(pkt[3])
	if nbLen != len(pkt)-4 {
		t.Errorf("NetBIOS length = %d, want %d", nbLen, len(pkt)-4)
	}

	smb := pkt[4:]

	// SMB2 signature
	if smb[0] != 0xFE || smb[1] != 'S' || smb[2] != 'M' || smb[3] != 'B' {
		t.Error("missing SMB2 protocol signature")
	}

	// Structure size
	structSize := binary.LittleEndian.Uint16(smb[4:6])
	if structSize != 64 {
		t.Errorf("header StructureSize = %d, want 64", structSize)
	}

	// Command should be Negotiate (0)
	cmd := binary.LittleEndian.Uint16(smb[12:14])
	if cmd != 0 {
		t.Errorf("command = %d, want 0 (Negotiate)", cmd)
	}

	// Negotiate body
	neg := smb[64:]
	dialectCount := binary.LittleEndian.Uint16(neg[2:4])
	if dialectCount != 5 {
		t.Errorf("dialect count = %d, want 5", dialectCount)
	}

	// Verify dialect values
	dialects := neg[36:]
	expected := []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
	for i, want := range expected {
		got := binary.LittleEndian.Uint16(dialects[2*i:])
		if got != want {
			t.Errorf("dialect[%d] = 0x%04x, want 0x%04x", i, got, want)
		}
	}
}

func TestBuildSessionSetup(t *testing.T) {
	secBlob := []byte("test-security-blob")
	pkt := buildSessionSetup(secBlob)

	// NetBIOS header
	if pkt[0] != 0x00 {
		t.Errorf("NetBIOS type = 0x%02x, want 0x00", pkt[0])
	}

	smb := pkt[4:]

	// Command should be Session Setup (1)
	cmd := binary.LittleEndian.Uint16(smb[12:14])
	if cmd != 1 {
		t.Errorf("command = %d, want 1 (Session Setup)", cmd)
	}

	// Session setup body
	sess := smb[64:]
	structSize := binary.LittleEndian.Uint16(sess[0:2])
	if structSize != 25 {
		t.Errorf("session StructureSize = %d, want 25", structSize)
	}

	// Verify security blob is present
	secOffset := binary.LittleEndian.Uint16(sess[12:14])
	secLen := binary.LittleEndian.Uint16(sess[14:16])
	if secLen != uint16(len(secBlob)) {
		t.Errorf("secBlobLen = %d, want %d", secLen, len(secBlob))
	}
	gotBlob := smb[secOffset : secOffset+secLen]
	if string(gotBlob) != string(secBlob) {
		t.Errorf("security blob mismatch")
	}
}

func TestDecodeUTF16LE(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"HELLO", "HELLO"},
		{"dc01.corp.local", "dc01.corp.local"},
		{"", ""},
	}
	for _, tt := range tests {
		encoded := encodeUTF16LE(tt.input)
		got := decodeUTF16LE(encoded)
		if got != tt.want {
			t.Errorf("decodeUTF16LE(encode(%q)) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
