package snmp

import (
	"context"
	"fmt"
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

// OIDs for sysName and sysDescr.
var (
	oidSysName  = []int{1, 3, 6, 1, 2, 1, 1, 5, 0}
	oidSysDescr = []int{1, 3, 6, 1, 2, 1, 1, 1, 0}
)

// Detector queries SNMP sysName (and sysDescr) via SNMPv2c GET on UDP 161
// to discover the configured hostname of network devices.
type Detector struct {
	Timeout   time.Duration
	Community string // default "public"
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "snmp",
		Priority: 30,
		Requires: []string{"ip"},
		Provides: []string{"hostname"},
	}
}

// Detect sends an SNMPv2c GET for sysName and sysDescr and enriches the device.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	if dev.Extras != nil {
		if _, ok := dev.Extras["snmp.sysname"]; ok {
			return nil
		}
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	community := d.Community
	if community == "" {
		community = "public"
	}

	addr := fmt.Sprintf("%s:161", dev.IP.String())
	conn, err := dialFunc(ctx, addr, timeout)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	pkt := buildGetRequest(community, 1, oidSysName, oidSysDescr)
	if _, err := conn.Write(pkt); err != nil {
		return nil
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}

	varbinds := parseResponse(buf[:n])
	if len(varbinds) == 0 {
		return nil
	}

	if dev.Extras == nil {
		dev.Extras = make(map[string]any)
	}

	for _, vb := range varbinds {
		oidStr := oidToString(vb.oid)
		switch oidStr {
		case "1.3.6.1.2.1.1.5.0": // sysName
			name := strings.TrimSpace(vb.value)
			if name == "" {
				continue
			}
			dev.Extras["snmp.sysname"] = name

			// Deduplicated, case-insensitive append.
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

		case "1.3.6.1.2.1.1.1.0": // sysDescr
			desc := strings.TrimSpace(vb.value)
			if desc != "" {
				dev.Extras["snmp.sysdescr"] = desc
			}
		}
	}

	return nil
}

// varbind holds a parsed OID-value pair from the SNMP response.
type varbind struct {
	oid   []int
	value string
}

// oidToString converts an OID integer slice to dotted notation.
func oidToString(oid []int) string {
	parts := make([]string, len(oid))
	for i, v := range oid {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, ".")
}

// ---------------------------------------------------------------------------
// BER / ASN.1 encoding helpers
// ---------------------------------------------------------------------------

// encodeLength produces a BER definite-length encoding.
func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	// Determine how many bytes we need for the length value.
	var tmp []byte
	v := n
	for v > 0 {
		tmp = append([]byte{byte(v & 0xff)}, tmp...)
		v >>= 8
	}
	return append([]byte{byte(0x80 | len(tmp))}, tmp...)
}

// encodeInteger encodes an ASN.1 INTEGER (tag 0x02).
func encodeInteger(v int) []byte {
	// Encode value bytes in big-endian, minimum bytes, signed.
	if v == 0 {
		return []byte{0x02, 0x01, 0x00}
	}

	var buf []byte
	if v > 0 {
		for tmp := v; tmp > 0; tmp >>= 8 {
			buf = append([]byte{byte(tmp & 0xff)}, buf...)
		}
		// If high bit is set, prepend 0x00 to keep it positive.
		if buf[0]&0x80 != 0 {
			buf = append([]byte{0x00}, buf...)
		}
	} else {
		if v == -1 {
			buf = []byte{0xff}
		} else {
			for tmp := v; tmp < -1; tmp >>= 8 {
				buf = append([]byte{byte(tmp & 0xff)}, buf...)
			}
			if buf[0]&0x80 == 0 {
				buf = append([]byte{0xff}, buf...)
			}
		}
	}

	out := []byte{0x02}
	out = append(out, encodeLength(len(buf))...)
	out = append(out, buf...)
	return out
}

// encodeOctetString encodes an ASN.1 OCTET STRING (tag 0x04).
func encodeOctetString(s string) []byte {
	out := []byte{0x04}
	out = append(out, encodeLength(len(s))...)
	out = append(out, []byte(s)...)
	return out
}

// encodeNull encodes an ASN.1 NULL (tag 0x05, length 0).
func encodeNull() []byte {
	return []byte{0x05, 0x00}
}

// encodeSequence wraps data in an ASN.1 SEQUENCE (tag 0x30).
func encodeSequence(data []byte) []byte {
	out := []byte{0x30}
	out = append(out, encodeLength(len(data))...)
	out = append(out, data...)
	return out
}

// encodeOID encodes an ASN.1 OBJECT IDENTIFIER (tag 0x06).
// The first two components are merged: first*40 + second.
func encodeOID(oid []int) []byte {
	if len(oid) < 2 {
		return []byte{0x06, 0x00}
	}

	var body []byte
	body = append(body, byte(oid[0]*40+oid[1]))

	for i := 2; i < len(oid); i++ {
		body = append(body, encodeOIDComponent(oid[i])...)
	}

	out := []byte{0x06}
	out = append(out, encodeLength(len(body))...)
	out = append(out, body...)
	return out
}

// encodeOIDComponent encodes a single OID sub-identifier using base-128.
func encodeOIDComponent(v int) []byte {
	if v < 128 {
		return []byte{byte(v)}
	}
	var parts []byte
	for v > 0 {
		parts = append([]byte{byte(v & 0x7f)}, parts...)
		v >>= 7
	}
	// Set continuation bit on all but the last byte.
	for i := 0; i < len(parts)-1; i++ {
		parts[i] |= 0x80
	}
	return parts
}

// buildGetRequest constructs an SNMPv2c GET request packet.
func buildGetRequest(community string, requestID int, oids ...[]int) []byte {
	// Build varbind list.
	var varbindData []byte
	for _, oid := range oids {
		var vb []byte
		vb = append(vb, encodeOID(oid)...)
		vb = append(vb, encodeNull()...)
		varbindData = append(varbindData, encodeSequence(vb)...)
	}
	varbindList := encodeSequence(varbindData)

	// Build GetRequest PDU (context-specific tag 0, constructed = 0xa0).
	var pduBody []byte
	pduBody = append(pduBody, encodeInteger(requestID)...)
	pduBody = append(pduBody, encodeInteger(0)...) // error-status
	pduBody = append(pduBody, encodeInteger(0)...) // error-index
	pduBody = append(pduBody, varbindList...)

	pdu := []byte{0xa0}
	pdu = append(pdu, encodeLength(len(pduBody))...)
	pdu = append(pdu, pduBody...)

	// Build top-level SEQUENCE.
	var msgBody []byte
	msgBody = append(msgBody, encodeInteger(1)...)          // version: SNMPv2c
	msgBody = append(msgBody, encodeOctetString(community)...)
	msgBody = append(msgBody, pdu...)

	return encodeSequence(msgBody)
}

// ---------------------------------------------------------------------------
// BER / ASN.1 decoding helpers
// ---------------------------------------------------------------------------

// decodeLength reads a BER length and returns (length, bytesConsumed).
func decodeLength(data []byte) (int, int) {
	if len(data) == 0 {
		return 0, 0
	}
	if data[0] < 0x80 {
		return int(data[0]), 1
	}
	numBytes := int(data[0] & 0x7f)
	if numBytes == 0 || numBytes > 4 || len(data) < 1+numBytes {
		return 0, 0
	}
	length := 0
	for i := 0; i < numBytes; i++ {
		length = length<<8 | int(data[1+i])
	}
	return length, 1 + numBytes
}

// decodeTLV reads a tag-length-value at the given offset and returns
// (tag, value bytes, next offset). Returns (-1, nil, offset) on failure.
func decodeTLV(data []byte, offset int) (int, []byte, int) {
	if offset >= len(data) {
		return -1, nil, offset
	}
	tag := int(data[offset])
	offset++

	length, consumed := decodeLength(data[offset:])
	if consumed == 0 {
		return -1, nil, offset
	}
	offset += consumed

	if offset+length > len(data) {
		return -1, nil, offset
	}

	value := data[offset : offset+length]
	return tag, value, offset + length
}

// decodeOID parses the body of an OID value into integer components.
func decodeOID(data []byte) []int {
	if len(data) == 0 {
		return nil
	}
	// First byte encodes first two components.
	oid := []int{int(data[0]) / 40, int(data[0]) % 40}

	i := 1
	for i < len(data) {
		var v int
		for i < len(data) {
			b := data[i]
			i++
			if v > (1<<24) { // overflow protection
				v = 0
				break
			}
			v = v<<7 | int(b&0x7f)
			if b&0x80 == 0 {
				break
			}
		}
		oid = append(oid, v)
	}
	return oid
}

// parseResponse extracts varbinds from an SNMPv2c GET-response packet.
func parseResponse(data []byte) []varbind {
	// Top-level SEQUENCE.
	tag, seqBody, _ := decodeTLV(data, 0)
	if tag != 0x30 {
		return nil
	}

	// Skip version (INTEGER).
	_, _, off := decodeTLV(seqBody, 0)
	// Skip community (OCTET STRING).
	_, _, off = decodeTLV(seqBody, off)

	// Response PDU (tag 0xa2 for GetResponse).
	pduTag, pduBody, _ := decodeTLV(seqBody, off)
	if pduTag != 0xa2 {
		return nil
	}

	// Skip request-id, error-status, error-index.
	_, _, poff := decodeTLV(pduBody, 0)
	_, _, poff = decodeTLV(pduBody, poff)
	_, _, poff = decodeTLV(pduBody, poff)

	// Varbind list (SEQUENCE).
	vbTag, vbListBody, _ := decodeTLV(pduBody, poff)
	if vbTag != 0x30 {
		return nil
	}

	// Iterate varbinds.
	var results []varbind
	vbOff := 0
	for vbOff < len(vbListBody) {
		// Each varbind is a SEQUENCE { OID, value }.
		tag, vbBody, nextOff := decodeTLV(vbListBody, vbOff)
		if tag != 0x30 {
			break
		}
		vbOff = nextOff

		// OID.
		oidTag, oidBody, innerOff := decodeTLV(vbBody, 0)
		if oidTag != 0x06 {
			continue
		}
		oid := decodeOID(oidBody)

		// Value — expect OCTET STRING (0x04).
		valTag, valBody, _ := decodeTLV(vbBody, innerOff)
		if valTag != 0x04 {
			continue
		}

		results = append(results, varbind{
			oid:   oid,
			value: string(valBody),
		})
	}

	return results
}
