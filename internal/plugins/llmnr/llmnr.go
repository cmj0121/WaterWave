package llmnr

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"time"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugin"
)

// dialFunc is a function variable for testability.
var dialFunc = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "udp4", addr)
}

// Detector queries LLMNR (Link-Local Multicast Name Resolution) on UDP 5355
// to discover hostnames via PTR reverse-lookup queries.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "llmnr",
		Priority: 26,
		Requires: []string{"ip"},
		Provides: []string{"hostname"},
	}
}

// Detect sends a LLMNR PTR query for the device's reverse IP and parses the response.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	// Don't overwrite existing LLMNR data.
	if dev.Extras != nil {
		if _, ok := dev.Extras["llmnr.name"]; ok {
			return nil
		}
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	addr := fmt.Sprintf("%s:5355", dev.IP.String())
	conn, err := dialFunc(ctx, addr, timeout)
	if err != nil {
		return nil // can't reach, not an error
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	txID := uint16(rand.IntN(0xFFFF) + 1)
	query := buildQuery(txID, dev.IP)
	if _, err := conn.Write(query); err != nil {
		return nil
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return nil // timeout or unreachable
	}

	hostname := parseResponse(buf[:n])
	if hostname == "" {
		return nil
	}

	if dev.Extras == nil {
		dev.Extras = make(map[string]any)
	}
	dev.Extras["llmnr.name"] = hostname

	// Add to hostnames if not already present.
	found := false
	for _, h := range dev.Hostnames {
		if strings.EqualFold(h, hostname) {
			found = true
			break
		}
	}
	if !found {
		dev.Hostnames = append(dev.Hostnames, hostname)
	}

	return nil
}

// buildQuery constructs a LLMNR PTR query packet for the given IP address.
func buildQuery(txID uint16, ip net.IP) []byte {
	var pkt []byte

	// Header (12 bytes).
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], txID)
	binary.BigEndian.PutUint16(header[2:4], 0x0000) // flags: standard query
	binary.BigEndian.PutUint16(header[4:6], 1)      // questions: 1
	// answer, authority, additional all zero
	pkt = append(pkt, header...)

	// Question section: reverse IP domain name + type + class.
	pkt = append(pkt, encodeReverseName(ip)...)
	typ := make([]byte, 4)
	binary.BigEndian.PutUint16(typ[0:2], 12) // PTR
	binary.BigEndian.PutUint16(typ[2:4], 1)  // IN
	pkt = append(pkt, typ...)

	return pkt
}

// encodeReverseName produces the DNS wire-format encoding of the reverse
// lookup name for an IPv4 address, e.g. "1.168.192.in-addr.arpa".
func encodeReverseName(ip net.IP) []byte {
	v4 := ip.To4()
	if v4 == nil {
		return []byte{0}
	}

	// Build labels in reverse order: d.c.b.a.in-addr.arpa
	labels := []string{
		fmt.Sprintf("%d", v4[3]),
		fmt.Sprintf("%d", v4[2]),
		fmt.Sprintf("%d", v4[1]),
		fmt.Sprintf("%d", v4[0]),
		"in-addr",
		"arpa",
	}

	var encoded []byte
	for _, label := range labels {
		encoded = append(encoded, byte(len(label)))
		encoded = append(encoded, []byte(label)...)
	}
	encoded = append(encoded, 0) // null terminator
	return encoded
}

// parseResponse extracts a hostname from a LLMNR PTR response.
func parseResponse(data []byte) string {
	// Minimum header size.
	if len(data) < 12 {
		return ""
	}

	// Check that this is a response (QR bit set).
	flags := binary.BigEndian.Uint16(data[2:4])
	if flags&0x8000 == 0 {
		return "" // not a response
	}

	answerCount := binary.BigEndian.Uint16(data[6:8])
	if answerCount == 0 {
		return ""
	}

	// Skip the question section.
	offset := 12
	offset = skipDNSName(data, offset)
	if offset < 0 || offset+4 > len(data) {
		return ""
	}
	offset += 4 // skip QTYPE + QCLASS

	// Parse the first answer.
	// Skip answer name.
	offset = skipDNSName(data, offset)
	if offset < 0 || offset+10 > len(data) {
		return ""
	}

	// Check type is PTR (12).
	aType := binary.BigEndian.Uint16(data[offset : offset+2])
	if aType != 12 {
		return ""
	}
	offset += 2 // type
	offset += 2 // class
	offset += 4 // TTL

	rdLen := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	offset += 2

	if offset+rdLen > len(data) {
		return ""
	}

	// Read PTR RDATA: a domain name.
	name := readDNSName(data, offset)
	// Strip trailing dot if present.
	name = strings.TrimSuffix(name, ".")
	return name
}

// skipDNSName advances past a DNS wire-format name, handling compression pointers.
func skipDNSName(data []byte, offset int) int {
	if offset < 0 || offset >= len(data) {
		return -1
	}
	for {
		if offset >= len(data) {
			return -1
		}
		length := int(data[offset])
		if length == 0 {
			return offset + 1
		}
		// Compression pointer (two bytes).
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				return -1
			}
			return offset + 2
		}
		offset += 1 + length
	}
}

// readDNSName reads a DNS wire-format name, handling compression pointers.
func readDNSName(data []byte, offset int) string {
	var labels []string
	visited := make(map[int]bool) // prevent infinite loops from malformed pointers
	for offset >= 0 && offset < len(data) {

		if visited[offset] {
			break
		}
		visited[offset] = true

		length := int(data[offset])
		if length == 0 {
			break
		}
		// Compression pointer.
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(data) {
				break
			}
			ptr := int(binary.BigEndian.Uint16(data[offset:offset+2])) & 0x3FFF
			offset = ptr
			continue
		}
		offset++
		if offset+length > len(data) {
			break
		}
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}
	return strings.Join(labels, ".")
}
