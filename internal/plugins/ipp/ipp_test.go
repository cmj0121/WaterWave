package ipp

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Detector{}
	meta := d.Metadata()

	if meta.Name != "ipp" {
		t.Errorf("name = %q, want %q", meta.Name, "ipp")
	}
	if meta.Priority != 55 {
		t.Errorf("priority = %d, want %d", meta.Priority, 55)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "ip" {
		t.Errorf("requires = %v, want [ip]", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "ipp" {
		t.Errorf("provides = %v, want [ipp]", meta.Provides)
	}
}

// buildMockIPPResponse constructs a minimal IPP response with the given attributes.
func buildMockIPPResponse(attrs map[string]string) []byte {
	var buf bytes.Buffer

	// Version: IPP 2.0
	buf.Write([]byte{0x02, 0x00})
	// Status: successful-ok (0x0000)
	buf.Write([]byte{0x00, 0x00})
	// Request ID: 1
	buf.Write([]byte{0x00, 0x00, 0x00, 0x01})

	// Operation-attributes group
	buf.WriteByte(0x01)
	writeAttribute(&buf, 0x47, "attributes-charset", "utf-8")
	writeAttribute(&buf, 0x48, "attributes-natural-language", "en")

	// Printer-attributes group (tag 0x04)
	buf.WriteByte(0x04)
	for name, value := range attrs {
		if name == "printer-state" {
			// Encode as enum (0x23) with 4-byte integer value
			buf.WriteByte(0x23)
			_ = binary.Write(&buf, binary.BigEndian, int16(len(name)))
			buf.WriteString(name)
			_ = binary.Write(&buf, binary.BigEndian, int16(4))
			v := uint32(3) // default idle
			if _, err := fmt.Sscanf(value, "%d", &v); err == nil {
				_ = binary.Write(&buf, binary.BigEndian, v)
			} else {
				_ = binary.Write(&buf, binary.BigEndian, uint32(3))
			}
		} else {
			writeAttribute(&buf, 0x41, name, value)
		}
	}

	// End of attributes
	buf.WriteByte(0x03)

	return buf.Bytes()
}

func TestDetectWithPrinter(t *testing.T) {
	original := httpPost
	defer func() { httpPost = original }()

	httpPost = func(_ context.Context, _ string, _ string, _ []byte, _ time.Duration) ([]byte, error) {
		resp := buildMockIPPResponse(map[string]string{
			"printer-make-and-model": "HP LaserJet Pro M404",
			"printer-name":          "Office-Printer",
			"printer-info":          "2nd Floor Printer",
			"printer-state":         "3",
		})
		return resp, nil
	}

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 100)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if model, ok := dev.Extras["ipp.model"]; !ok || model != "HP LaserJet Pro M404" {
		t.Errorf("ipp.model = %v, want %q", dev.Extras["ipp.model"], "HP LaserJet Pro M404")
	}
	if name, ok := dev.Extras["ipp.name"]; !ok || name != "Office-Printer" {
		t.Errorf("ipp.name = %v, want %q", dev.Extras["ipp.name"], "Office-Printer")
	}
	if info, ok := dev.Extras["ipp.info"]; !ok || info != "2nd Floor Printer" {
		t.Errorf("ipp.info = %v, want %q", dev.Extras["ipp.info"], "2nd Floor Printer")
	}
	if state, ok := dev.Extras["ipp.state"]; !ok || state != "3" {
		t.Errorf("ipp.state = %v, want %q", dev.Extras["ipp.state"], "3")
	}

	// Verify hostname was added
	found := false
	for _, h := range dev.Hostnames {
		if h == "Office-Printer" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected hostname %q in %v", "Office-Printer", dev.Hostnames)
	}
}

func TestDetectNoPrinter(t *testing.T) {
	original := httpPost
	defer func() { httpPost = original }()

	httpPost = func(_ context.Context, _ string, _ string, _ []byte, _ time.Duration) ([]byte, error) {
		return nil, fmt.Errorf("connection refused")
	}

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 100)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when connection fails")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectAlreadyEnriched(t *testing.T) {
	original := httpPost
	called := false
	httpPost = func(_ context.Context, _ string, _ string, _ []byte, _ time.Duration) ([]byte, error) {
		called = true
		return nil, nil
	}
	defer func() { httpPost = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 100),
		Extras: map[string]any{"ipp.model": "Existing Printer"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if called {
		t.Error("should not make HTTP request when already enriched")
	}
	if dev.Extras["ipp.model"] != "Existing Printer" {
		t.Error("should not overwrite existing ipp.model")
	}
}

func TestBuildGetAttributes(t *testing.T) {
	uri := "ipp://192.168.1.100:631/ipp/print"
	data := buildGetAttributes(uri)

	// Check version
	if data[0] != 0x02 || data[1] != 0x00 {
		t.Errorf("version = %02x%02x, want 0200", data[0], data[1])
	}

	// Check operation-id (Get-Printer-Attributes = 0x000B)
	if data[2] != 0x00 || data[3] != 0x0B {
		t.Errorf("operation-id = %02x%02x, want 000B", data[2], data[3])
	}

	// Check request-id = 1
	reqID := binary.BigEndian.Uint32(data[4:8])
	if reqID != 1 {
		t.Errorf("request-id = %d, want 1", reqID)
	}

	// Check operation-attributes-tag
	if data[8] != 0x01 {
		t.Errorf("attributes-tag = %02x, want 01", data[8])
	}

	// Check end-of-attributes tag
	if data[len(data)-1] != 0x03 {
		t.Errorf("last byte = %02x, want 03 (end-of-attributes)", data[len(data)-1])
	}

	// Verify the printer-uri is embedded in the request
	if !bytes.Contains(data, []byte(uri)) {
		t.Error("request should contain printer-uri")
	}

	// Verify requested attributes are present
	if !bytes.Contains(data, []byte("printer-make-and-model")) {
		t.Error("request should contain printer-make-and-model")
	}
	if !bytes.Contains(data, []byte("printer-name")) {
		t.Error("request should contain printer-name")
	}
}

func TestParseAttributes(t *testing.T) {
	// Build a known response and parse it.
	response := buildMockIPPResponse(map[string]string{
		"printer-make-and-model": "Canon PIXMA MG3620",
		"printer-name":          "Canon-Printer",
		"printer-state":         "4",
	})

	attrs := parseAttributes(response)

	if v, ok := attrs["printer-make-and-model"]; !ok || v != "Canon PIXMA MG3620" {
		t.Errorf("printer-make-and-model = %q, want %q", v, "Canon PIXMA MG3620")
	}
	if v, ok := attrs["printer-name"]; !ok || v != "Canon-Printer" {
		t.Errorf("printer-name = %q, want %q", v, "Canon-Printer")
	}
	if v, ok := attrs["printer-state"]; !ok || v != "4" {
		t.Errorf("printer-state = %q, want %q", v, "4")
	}
}

func TestParseAttributesEmpty(t *testing.T) {
	attrs := parseAttributes(nil)
	if len(attrs) != 0 {
		t.Errorf("expected empty map, got %v", attrs)
	}

	attrs = parseAttributes([]byte{0x00, 0x01, 0x02})
	if len(attrs) != 0 {
		t.Errorf("expected empty map for short data, got %v", attrs)
	}
}
