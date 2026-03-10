package netbios

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// dialUDP is a function variable for testability.
var dialUDP = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "udp4", addr)
}

// Detector queries NetBIOS Name Service (NBNS) on UDP 137 to discover
// Windows/Samba computer names and workgroups.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "netbios",
		Priority: 25,
		Requires: []string{"ip"},
		Provides: []string{"hostname"},
	}
}

// Detect sends a NetBIOS wildcard name query to the device and parses the response.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	addr := fmt.Sprintf("%s:137", dev.IP.String())
	conn, err := dialUDP(ctx, addr, timeout)
	if err != nil {
		return nil // can't reach, not an error
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Send wildcard name query.
	query := buildNameQuery()
	if _, err := conn.Write(query); err != nil {
		return nil
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return nil // timeout or unreachable
	}

	names := parseNameResponse(buf[:n])
	if len(names) == 0 {
		return nil
	}

	// First unique name (type 0x00) is typically the computer name.
	for _, entry := range names {
		if entry.nameType == 0x00 && !entry.group {
			name := strings.TrimSpace(entry.name)
			if name != "" {
				// Add to hostnames if not already present.
				found := false
				for _, h := range dev.Hostnames {
					if strings.EqualFold(h, name) {
						found = true
						break
					}
				}
				if !found {
					dev.Hostnames = append(dev.Hostnames, name)
				}

				if dev.Extras == nil {
					dev.Extras = make(map[string]any)
				}
				dev.Extras["netbios.name"] = name
				break
			}
		}
	}

	// Find workgroup/domain (group name, type 0x00).
	for _, entry := range names {
		if entry.nameType == 0x00 && entry.group {
			wg := strings.TrimSpace(entry.name)
			if wg != "" {
				if dev.Extras == nil {
					dev.Extras = make(map[string]any)
				}
				dev.Extras["netbios.workgroup"] = wg
				break
			}
		}
	}

	return nil
}

type nbnsEntry struct {
	name     string
	nameType byte
	group    bool
}

// buildNameQuery creates a NetBIOS Name Service wildcard query packet.
func buildNameQuery() []byte {
	pkt := make([]byte, 50)

	// Transaction ID.
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001)

	// Flags: standard query, recursion desired.
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000)

	// Questions: 1.
	binary.BigEndian.PutUint16(pkt[4:6], 1)

	// Encoded wildcard name: "*" padded to 15 bytes, then null-terminated.
	// NetBIOS first-level encoding: each byte becomes two bytes.
	// '*' (0x2A) → 'C', 'K'; space (0x20) → 'C', 'A'
	pkt[12] = 32 // length of encoded name
	encoded := encodeName("*")
	copy(pkt[13:45], encoded)
	pkt[45] = 0 // null terminator

	// Type: NBSTAT (0x0021), Class: IN (0x0001).
	binary.BigEndian.PutUint16(pkt[46:48], 0x0021)
	binary.BigEndian.PutUint16(pkt[48:50], 0x0001)

	return pkt
}

// encodeName performs NetBIOS first-level encoding on a name.
func encodeName(name string) []byte {
	// Pad to 16 bytes with spaces.
	padded := make([]byte, 16)
	for i := range padded {
		padded[i] = ' '
	}
	copy(padded, []byte(name))

	encoded := make([]byte, 32)
	for i, b := range padded {
		encoded[i*2] = (b >> 4) + 'A'
		encoded[i*2+1] = (b & 0x0F) + 'A'
	}
	return encoded
}

// parseNameResponse extracts name entries from an NBNS response.
func parseNameResponse(data []byte) []nbnsEntry {
	// Minimum: 12-byte header + answer section.
	if len(data) < 57 {
		return nil
	}

	// Skip to answer section. The query name is at offset 12.
	// Find the end of the name (null byte after encoded name).
	offset := 12
	for offset < len(data) && data[offset] != 0 {
		length := int(data[offset])
		offset += 1 + length
	}
	if offset >= len(data) {
		return nil
	}
	offset++ // skip null terminator

	// Skip type (2) + class (2) + TTL (4) + data length (2).
	offset += 10
	if offset >= len(data) {
		return nil
	}

	// Number of names.
	numNames := int(data[offset])
	offset++

	var entries []nbnsEntry
	for i := 0; i < numNames && offset+18 <= len(data); i++ {
		name := string(data[offset : offset+15])
		nameType := data[offset+15]
		flags := binary.BigEndian.Uint16(data[offset+16 : offset+18])
		group := flags&0x8000 != 0

		entries = append(entries, nbnsEntry{
			name:     name,
			nameType: nameType,
			group:    group,
		})
		offset += 18
	}

	return entries
}
