package smb

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"
	"unicode/utf16"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector performs an SMB negotiate to detect computer name and domain.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "smb",
		Priority: 48,
		Requires: []string{"ip"},
		Provides: []string{"smb"},
	}
}

// dialFunc is a function variable for testability.
var dialFunc = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", addr)
}

// ntlmInfo holds parsed NTLMSSP challenge data.
type ntlmInfo struct {
	ComputerName string
	DomainName   string
	DNSComputer  string
	DNSDomain    string
}

// Detect connects to port 445, performs an SMB2 negotiate and NTLMSSP exchange
// to extract computer name and domain information.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	if dev.HasExtra("smb.computer") {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	addr := fmt.Sprintf("%s:445", dev.IP.String())
	conn, err := dialFunc(ctx, addr, timeout)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Step 1: Send SMB2 Negotiate and read response.
	if _, err := conn.Write(buildNegotiate()); err != nil {
		return nil
	}

	negResp, err := readNetBIOSMessage(conn)
	if err != nil {
		return nil
	}

	dialect, _ := parseNegotiateResponse(negResp)
	if dialect == 0 {
		return nil
	}

	// Step 2: Send Session Setup with NTLMSSP_NEGOTIATE.
	if _, err := conn.Write(buildSessionSetup(buildNTLMSSPNegotiate())); err != nil {
		return nil
	}

	sessResp, err := readNetBIOSMessage(conn)
	if err != nil {
		return nil
	}

	secBlob := parseSessionSetupResponse(sessResp)
	if secBlob == nil {
		return nil
	}

	info := parseNTLMSSPChallenge(secBlob)
	if info == nil {
		return nil
	}

	if info.ComputerName != "" {
		dev.SetExtra("smb.computer", info.ComputerName)
		dev.AddHostname(info.ComputerName)
	}
	if info.DomainName != "" {
		dev.SetExtra("smb.domain", info.DomainName)
	}
	if info.DNSComputer != "" {
		dev.SetExtra("smb.dns", info.DNSComputer)
		dev.AddHostname(info.DNSComputer)
	}
	if info.DNSDomain != "" {
		dev.SetExtra("smb.dnsdomain", info.DNSDomain)
	}

	return nil
}

// readNetBIOSMessage reads a NetBIOS session message (4-byte header + payload).
func readNetBIOSMessage(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := readFull(conn, hdr); err != nil {
		return nil, err
	}
	length := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if length == 0 || length > 65536 {
		return nil, fmt.Errorf("invalid NetBIOS length: %d", length)
	}
	payload := make([]byte, length)
	if _, err := readFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// readFull reads exactly len(buf) bytes from conn.
func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// buildNegotiate constructs an SMB2 Negotiate request with multi-protocol
// dialect negotiation (SMB 2.0.2, 2.1, 3.0, 3.0.2, 3.1.1).
func buildNegotiate() []byte {
	// SMB2 header: 64 bytes
	// SMB2 Negotiate body: 36 bytes + dialects (5 * 2 = 10 bytes)
	bodyLen := 36 + 10
	smbLen := 64 + bodyLen

	pkt := make([]byte, 4+smbLen)

	// NetBIOS header
	pkt[0] = 0x00
	pkt[1] = byte(smbLen >> 16)
	pkt[2] = byte(smbLen >> 8)
	pkt[3] = byte(smbLen)

	smb := pkt[4:]

	// SMB2 header
	copy(smb[0:4], []byte{0xFE, 'S', 'M', 'B'}) // Protocol ID
	binary.LittleEndian.PutUint16(smb[4:6], 64)   // Structure Size
	// CreditCharge(2), Status(4), Command(2) all zero = Negotiate
	binary.LittleEndian.PutUint16(smb[12:14], 0) // Command: Negotiate = 0
	binary.LittleEndian.PutUint16(smb[14:16], 1) // Credits requested
	// Flags(4), NextCommand(4), MessageId(8), Reserved(4), TreeId(4), SessionId(8)
	// all zeroed

	// SMB2 Negotiate body (offset 64 from SMB2 header)
	neg := smb[64:]
	binary.LittleEndian.PutUint16(neg[0:2], 36)   // StructureSize
	binary.LittleEndian.PutUint16(neg[2:4], 5)     // DialectCount
	binary.LittleEndian.PutUint16(neg[4:6], 1)     // SecurityMode: signing enabled
	binary.LittleEndian.PutUint32(neg[8:12], 0x7F) // Capabilities
	// ClientGuid: 16 bytes at offset 12, leave zeroed

	// Dialects at offset 36
	dialects := neg[36:]
	binary.LittleEndian.PutUint16(dialects[0:2], 0x0202) // SMB 2.0.2
	binary.LittleEndian.PutUint16(dialects[2:4], 0x0210) // SMB 2.1
	binary.LittleEndian.PutUint16(dialects[4:6], 0x0300) // SMB 3.0
	binary.LittleEndian.PutUint16(dialects[6:8], 0x0302) // SMB 3.0.2
	binary.LittleEndian.PutUint16(dialects[8:10], 0x0311) // SMB 3.1.1

	return pkt
}

// parseNegotiateResponse extracts the dialect from an SMB2 negotiate response.
func parseNegotiateResponse(data []byte) (dialect uint16, secBlob []byte) {
	// Minimum: 64 (header) + 65 (negotiate response body)
	if len(data) < 64+65 {
		return 0, nil
	}

	// Verify SMB2 signature
	if data[0] != 0xFE || data[1] != 'S' || data[2] != 'M' || data[3] != 'B' {
		return 0, nil
	}

	neg := data[64:]
	dialect = binary.LittleEndian.Uint16(neg[4:6])

	// Security buffer offset/length
	secBlobOffset := binary.LittleEndian.Uint16(neg[56:58])
	secBlobLen := binary.LittleEndian.Uint16(neg[58:60])

	if secBlobLen > 0 && int(secBlobOffset) >= 64 && int(secBlobOffset)+int(secBlobLen) <= len(data) {
		secBlob = data[secBlobOffset : secBlobOffset+secBlobLen]
	}

	return dialect, secBlob
}

// buildNTLMSSPNegotiate constructs an NTLMSSP Type 1 (Negotiate) message.
func buildNTLMSSPNegotiate() []byte {
	msg := make([]byte, 40)
	copy(msg[0:8], []byte("NTLMSSP\x00"))
	binary.LittleEndian.PutUint32(msg[8:12], 1) // Type 1 = Negotiate

	// Negotiate flags:
	// NTLMSSP_NEGOTIATE_UNICODE (0x01)
	// NTLMSSP_REQUEST_TARGET (0x04)
	// NTLMSSP_NEGOTIATE_NTLM (0x200)
	// NTLMSSP_NEGOTIATE_ALWAYS_SIGN (0x8000)
	// NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY (0x80000)
	flags := uint32(0x00088207)
	binary.LittleEndian.PutUint32(msg[12:16], flags)

	// Domain/workstation fields left at zero length/offset
	return msg
}

// buildSessionSetup constructs an SMB2 Session Setup request wrapping a
// security blob (NTLMSSP negotiate token).
func buildSessionSetup(secBlob []byte) []byte {
	// SMB2 header: 64 bytes
	// Session Setup body: 24 bytes (StructureSize=25, but padded)
	// then security blob
	bodyLen := 24 + len(secBlob)
	smbLen := 64 + bodyLen

	pkt := make([]byte, 4+smbLen)

	// NetBIOS header
	pkt[0] = 0x00
	pkt[1] = byte(smbLen >> 16)
	pkt[2] = byte(smbLen >> 8)
	pkt[3] = byte(smbLen)

	smb := pkt[4:]

	// SMB2 header
	copy(smb[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb[4:6], 64) // Structure Size
	binary.LittleEndian.PutUint16(smb[12:14], 1) // Command: Session Setup = 1
	binary.LittleEndian.PutUint16(smb[14:16], 1) // Credits requested

	// Session Setup body at offset 64
	sess := smb[64:]
	binary.LittleEndian.PutUint16(sess[0:2], 25) // StructureSize
	// Flags(1), SecurityMode(1), Capabilities(4), Channel(4) = zeroed
	sess[2] = 0    // Flags
	sess[3] = 0x01 // SecurityMode: signing enabled

	// PreviousSessionId at offset 16 (8 bytes, zeroed)

	// Security buffer offset (from beginning of SMB2 header) and length
	secOffset := uint16(64 + 24) // header + body
	binary.LittleEndian.PutUint16(sess[12:14], secOffset)
	binary.LittleEndian.PutUint16(sess[14:16], uint16(len(secBlob)))

	copy(sess[24:], secBlob)

	return pkt
}

// parseSessionSetupResponse extracts the security blob from an SMB2 Session
// Setup response.
func parseSessionSetupResponse(data []byte) []byte {
	// Minimum: 64 (header) + 8 (body without blob)
	if len(data) < 64+8 {
		return nil
	}

	// Verify SMB2 signature
	if data[0] != 0xFE || data[1] != 'S' || data[2] != 'M' || data[3] != 'B' {
		return nil
	}

	sess := data[64:]
	secBlobOffset := binary.LittleEndian.Uint16(sess[4:6])
	secBlobLen := binary.LittleEndian.Uint16(sess[6:8])

	if secBlobLen == 0 {
		return nil
	}

	// Offset is from the start of the SMB2 header
	start := int(secBlobOffset)
	end := start + int(secBlobLen)
	if start < 64 || end > len(data) {
		return nil
	}

	return data[start:end]
}

// parseNTLMSSPChallenge extracts computer and domain names from an NTLMSSP
// Type 2 (Challenge) message. The input may be a raw NTLMSSP message or
// wrapped in a GSS-API/SPNEGO envelope.
func parseNTLMSSPChallenge(blob []byte) *ntlmInfo {
	// Find NTLMSSP signature within blob (handles SPNEGO wrapping).
	idx := findNTLMSSP(blob)
	if idx < 0 {
		return nil
	}
	msg := blob[idx:]

	// Minimum NTLMSSP challenge: 8 (sig) + 4 (type) + 8 (target name fields)
	// + 4 (flags) + 8 (challenge) + 8 (reserved) + 8 (target info fields) = 48
	if len(msg) < 48 {
		return nil
	}

	msgType := binary.LittleEndian.Uint32(msg[8:12])
	if msgType != 2 {
		return nil
	}

	// Target Info fields at offset 40
	targetInfoLen := binary.LittleEndian.Uint16(msg[40:42])
	targetInfoOffset := binary.LittleEndian.Uint32(msg[44:48])

	if targetInfoLen == 0 || int(targetInfoOffset)+int(targetInfoLen) > len(msg) {
		return nil
	}

	info := &ntlmInfo{}
	parseAVPairs(msg[targetInfoOffset:targetInfoOffset+uint32(targetInfoLen)], info)

	return info
}

// findNTLMSSP searches for the "NTLMSSP\x00" signature in blob.
func findNTLMSSP(blob []byte) int {
	sig := []byte("NTLMSSP\x00")
	for i := 0; i <= len(blob)-len(sig); i++ {
		match := true
		for j := range sig {
			if blob[i+j] != sig[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// parseAVPairs extracts attribute-value pairs from the target info buffer.
func parseAVPairs(data []byte, info *ntlmInfo) {
	for len(data) >= 4 {
		avID := binary.LittleEndian.Uint16(data[0:2])
		avLen := binary.LittleEndian.Uint16(data[2:4])
		data = data[4:]

		if avID == 0 { // MsvAvEOL
			break
		}
		if int(avLen) > len(data) {
			break
		}

		value := decodeUTF16LE(data[:avLen])
		data = data[avLen:]

		switch avID {
		case 1: // MsvAvNbComputerName
			info.ComputerName = value
		case 2: // MsvAvNbDomainName
			info.DomainName = value
		case 3: // MsvAvDnsComputerName
			info.DNSComputer = value
		case 4: // MsvAvDnsDomainName
			info.DNSDomain = value
		}
	}
}

// decodeUTF16LE decodes a UTF-16LE byte slice to a Go string.
func decodeUTF16LE(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[2*i : 2*i+2])
	}
	return string(utf16.Decode(u16))
}
