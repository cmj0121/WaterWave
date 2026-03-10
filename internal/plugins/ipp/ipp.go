package ipp

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector probes IPP (port 631) to discover printer make, model, and name.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "ipp",
		Priority: 55,
		Requires: []string{"ip"},
		Provides: []string{"ipp"},
	}
}

// httpPost is a function variable for testability.
var httpPost = func(ctx context.Context, url, contentType string, body []byte, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	return io.ReadAll(resp.Body)
}

// Detect sends an IPP Get-Printer-Attributes request and extracts printer info.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	if dev.HasExtra("ipp.model") {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}

	printerURI := fmt.Sprintf("ipp://%s:631/ipp/print", dev.IP)
	url := fmt.Sprintf("http://%s:631/ipp/print", dev.IP)

	reqBody := buildGetAttributes(printerURI)
	respBody, err := httpPost(ctx, url, "application/ipp", reqBody, timeout)
	if err != nil {
		return nil
	}

	attrs := parseAttributes(respBody)
	if len(attrs) == 0 {
		return nil
	}

	if model, ok := attrs["printer-make-and-model"]; ok {
		dev.SetExtra("ipp.model", model)
	}
	if name, ok := attrs["printer-name"]; ok {
		dev.SetExtra("ipp.name", name)
		if name != "" {
			dev.AddHostname(name)
		}
	}
	if info, ok := attrs["printer-info"]; ok {
		dev.SetExtra("ipp.info", info)
	}
	if state, ok := attrs["printer-state"]; ok {
		dev.SetExtra("ipp.state", state)
	}

	return nil
}

// buildGetAttributes constructs a binary IPP Get-Printer-Attributes request.
func buildGetAttributes(printerURI string) []byte {
	var buf bytes.Buffer

	// Version: IPP 2.0
	buf.Write([]byte{0x02, 0x00})
	// Operation: Get-Printer-Attributes (0x000B)
	buf.Write([]byte{0x00, 0x0B})
	// Request ID: 1
	buf.Write([]byte{0x00, 0x00, 0x00, 0x01})

	// Begin operation-attributes group (tag 0x01)
	buf.WriteByte(0x01)

	// attributes-charset = "utf-8"
	writeAttribute(&buf, 0x47, "attributes-charset", "utf-8")
	// attributes-natural-language = "en"
	writeAttribute(&buf, 0x48, "attributes-natural-language", "en")
	// printer-uri
	writeAttribute(&buf, 0x45, "printer-uri", printerURI)
	// requested-attributes = "printer-make-and-model"
	writeAttribute(&buf, 0x44, "requested-attributes", "printer-make-and-model")
	// additional value: "printer-name"
	writeAttribute(&buf, 0x44, "", "printer-name")
	// additional value: "printer-info"
	writeAttribute(&buf, 0x44, "", "printer-info")
	// additional value: "printer-state"
	writeAttribute(&buf, 0x44, "", "printer-state")

	// End of attributes
	buf.WriteByte(0x03)

	return buf.Bytes()
}

// writeAttribute encodes a single IPP attribute:
//
//	tag (1) | name-length (2 BE) | name (var) | value-length (2 BE) | value (var)
func writeAttribute(buf *bytes.Buffer, tag byte, name, value string) {
	buf.WriteByte(tag)
	_ = binary.Write(buf, binary.BigEndian, int16(len(name)))
	buf.WriteString(name)
	_ = binary.Write(buf, binary.BigEndian, int16(len(value)))
	buf.WriteString(value)
}

// parseAttributes extracts text attributes from an IPP response body.
// It returns a map of attribute-name to string value for the attributes we
// care about. Only textWithoutLanguage (0x41), nameWithoutLanguage (0x42),
// keyword (0x44), and uri (0x45) tag types are decoded as strings.
// Integer values (0x21, e.g. printer-state) are converted to a decimal string.
func parseAttributes(data []byte) map[string]string {
	attrs := make(map[string]string)

	// Minimum IPP header: version(2) + status(2) + request-id(4) = 8 bytes
	if len(data) < 8 {
		return attrs
	}

	pos := 8 // skip header
	var currentName string

	for pos < len(data) {
		tag := data[pos]
		pos++

		// Group delimiter tags (0x00-0x0F)
		if tag <= 0x0F {
			if tag == 0x03 { // end-of-attributes
				break
			}
			currentName = ""
			continue
		}

		// Value tag — read name-length, name, value-length, value
		if pos+2 > len(data) {
			break
		}
		nameLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2

		if pos+nameLen > len(data) {
			break
		}
		name := string(data[pos : pos+nameLen])
		pos += nameLen

		if pos+2 > len(data) {
			break
		}
		valLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2

		if pos+valLen > len(data) {
			break
		}
		valBytes := data[pos : pos+valLen]
		pos += valLen

		if nameLen > 0 {
			currentName = name
		}

		// Decode based on tag type.
		switch tag {
		case 0x41, 0x42, 0x44, 0x45, 0x47, 0x48: // text/name/keyword/uri/charset/naturalLanguage
			attrs[currentName] = string(valBytes)
		case 0x21: // integer (e.g. printer-state)
			if valLen == 4 {
				v := binary.BigEndian.Uint32(valBytes)
				attrs[currentName] = fmt.Sprintf("%d", v)
			}
		case 0x23: // enum — same encoding as integer
			if valLen == 4 {
				v := binary.BigEndian.Uint32(valBytes)
				attrs[currentName] = fmt.Sprintf("%d", v)
			}
		}
	}

	return attrs
}
