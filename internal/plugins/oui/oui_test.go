package oui

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/echo/internal/device"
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
	if len(meta.Requires) != 1 || meta.Requires[0] != "none" {
		t.Errorf("expected Requires=[\"none\"], got %v", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "vendor" {
		t.Errorf("expected Provides=[\"vendor\"], got %v", meta.Provides)
	}
}

func TestLookupApple(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0x3C, 0xE0, 0x72, 0xAA, 0xBB, 0xCC},
	}

	err := p.Detect(context.Background(), d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "Apple" {
		t.Errorf("expected Vendor=%q, got %q", "Apple", d.Vendor)
	}
}

func TestLookupSamsung(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0x8C, 0x77, 0x12, 0x11, 0x22, 0x33},
	}

	err := p.Detect(context.Background(), d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "Samsung" {
		t.Errorf("expected Vendor=%q, got %q", "Samsung", d.Vendor)
	}
}

func TestLookupGoogle(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0x3C, 0x5A, 0xB4, 0x00, 0x00, 0x00},
	}

	err := p.Detect(context.Background(), d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "Google" {
		t.Errorf("expected Vendor=%q, got %q", "Google", d.Vendor)
	}
}

func TestLookupRaspberryPi(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0xB8, 0x27, 0xEB, 0x12, 0x34, 0x56},
	}

	err := p.Detect(context.Background(), d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "Raspberry Pi" {
		t.Errorf("expected Vendor=%q, got %q", "Raspberry Pi", d.Vendor)
	}
}

func TestUnknownMAC(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: net.HardwareAddr{0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03},
	}

	err := p.Detect(context.Background(), d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "" {
		t.Errorf("expected Vendor to remain empty, got %q", d.Vendor)
	}
}

func TestNilMAC(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC: nil,
	}

	err := p.Detect(context.Background(), d)
	if err != nil {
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

	err := p.Detect(context.Background(), d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "" {
		t.Errorf("expected Vendor to remain empty, got %q", d.Vendor)
	}
}

func TestDoesNotOverwriteExistingVendor(t *testing.T) {
	p := &Plugin{}
	d := &device.Device{
		MAC:    net.HardwareAddr{0x3C, 0xE0, 0x72, 0xAA, 0xBB, 0xCC}, // Apple OUI
		Vendor: "CustomVendor",
	}

	err := p.Detect(context.Background(), d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Vendor != "CustomVendor" {
		t.Errorf("expected Vendor=%q to be preserved, got %q", "CustomVendor", d.Vendor)
	}
}
