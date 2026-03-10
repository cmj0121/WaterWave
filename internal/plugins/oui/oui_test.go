package oui

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	p := &Plugin{}
	meta := p.Metadata()

	if meta.Name != "oui" {
		t.Errorf("expected Name=%q, got %q", "oui", meta.Name)
	}
	if meta.Priority != 10 {
		t.Errorf("expected Priority=10, got %d", meta.Priority)
	}
}

func TestLookupApple(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0x3C, 0xE0, 0x72, 0xAA, 0xBB, 0xCC},
	}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(d.Vendor, "Apple") {
		t.Errorf("expected Vendor to contain 'Apple', got %q", d.Vendor)
	}
}

func TestLookupSamsung(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0x8C, 0x77, 0x12, 0x11, 0x22, 0x33},
	}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(d.Vendor, "Samsung") {
		t.Errorf("expected Vendor to contain 'Samsung', got %q", d.Vendor)
	}
}

func TestLookupGoogle(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0x3C, 0x5A, 0xB4, 0x00, 0x00, 0x00},
	}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(d.Vendor, "Google") {
		t.Errorf("expected Vendor to contain 'Google', got %q", d.Vendor)
	}
}

func TestLookupRaspberryPi(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0xB8, 0x27, 0xEB, 0x12, 0x34, 0x56},
	}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(d.Vendor, "Raspberry Pi") {
		t.Errorf("expected Vendor to contain 'Raspberry Pi', got %q", d.Vendor)
	}
}

func TestTableCoverage(t *testing.T) {
	if len(ouiTable) < 30000 {
		t.Errorf("expected 30000+ OUI entries, got %d", len(ouiTable))
	}
}

func TestUnknownMAC(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03},
	}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "" {
		t.Errorf("expected Vendor to remain empty, got %q", d.Vendor)
	}
}

func TestNilMAC(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "" {
		t.Errorf("expected Vendor to remain empty, got %q", d.Vendor)
	}
}

func TestShortMAC(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0x3C, 0xE0},
	}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "" {
		t.Errorf("expected Vendor to remain empty, got %q", d.Vendor)
	}
}

func TestLookupFunction(t *testing.T) {
	mac := net.HardwareAddr{0x3C, 0xE0, 0x72, 0xAA, 0xBB, 0xCC}
	vendor := Lookup(mac)
	if !strings.Contains(vendor, "Apple") {
		t.Errorf("Lookup: expected Apple, got %q", vendor)
	}
}

func TestLookupUnknown(t *testing.T) {
	mac := net.HardwareAddr{0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03}
	vendor := Lookup(mac)
	if vendor != "" {
		t.Errorf("Lookup: expected empty, got %q", vendor)
	}
}

func TestLookupShortMAC(t *testing.T) {
	vendor := Lookup([]byte{0x3C, 0xE0})
	if vendor != "" {
		t.Errorf("Lookup with 2-byte MAC: expected empty, got %q", vendor)
	}
}

func TestLookupNilMAC(t *testing.T) {
	vendor := Lookup(nil)
	if vendor != "" {
		t.Errorf("Lookup with nil MAC: expected empty, got %q", vendor)
	}
}

func TestDoesNotOverwriteExistingVendor(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC:    net.HardwareAddr{0x3C, 0xE0, 0x72, 0xAA, 0xBB, 0xCC},
		Vendor: "CustomVendor",
	}

	if err := p.Detect(context.Background(), d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "CustomVendor" {
		t.Errorf("expected Vendor=%q to be preserved, got %q", "CustomVendor", d.Vendor)
	}
}
