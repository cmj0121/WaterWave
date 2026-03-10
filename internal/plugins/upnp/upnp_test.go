package upnp

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

const sampleXML = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <friendlyName>Living Room TV</friendlyName>
    <manufacturer>Samsung</manufacturer>
    <modelName>UN55NU8000</modelName>
    <modelDescription>Smart TV</modelDescription>
    <serialNumber>ABC123</serialNumber>
    <UDN>uuid:4d696e69-4469-6d73-0000-000000000001</UDN>
  </device>
</root>`

func TestMetadata(t *testing.T) {
	d := &Detector{}
	meta := d.Metadata()

	if meta.Name != "upnp" {
		t.Errorf("name = %q, want %q", meta.Name, "upnp")
	}
	if meta.Priority != 55 {
		t.Errorf("priority = %d, want %d", meta.Priority, 55)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "ip" {
		t.Errorf("requires = %v, want [ip]", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "upnp" {
		t.Errorf("provides = %v, want [upnp]", meta.Provides)
	}
}

func TestDetectWithDescription(t *testing.T) {
	original := httpGet
	httpGet = func(_ context.Context, _ string, _ time.Duration) ([]byte, error) {
		return []byte(sampleXML), nil
	}
	defer func() { httpGet = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 100),
		Extras: map[string]any{"ssdp.location": "http://192.168.1.100:49152/description.xml"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	checks := map[string]string{
		"upnp.name":         "Living Room TV",
		"upnp.manufacturer": "Samsung",
		"upnp.model":        "UN55NU8000",
		"upnp.serial":       "ABC123",
	}
	for key, want := range checks {
		got, ok := dev.Extras[key]
		if !ok {
			t.Errorf("expected %s in Extras", key)
			continue
		}
		if got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}

	// Friendly name should be added as hostname.
	if len(dev.Hostnames) == 0 {
		t.Fatal("expected hostname to be added from friendly name")
	}
	if dev.Hostnames[0] != "Living Room TV" {
		t.Errorf("hostname = %q, want %q", dev.Hostnames[0], "Living Room TV")
	}
}

func TestDetectNoLocation(t *testing.T) {
	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 100),
		Extras: map[string]any{},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.HasExtra("upnp.model") {
		t.Error("should not set upnp.model without ssdp.location")
	}
}

func TestDetectAlreadyEnriched(t *testing.T) {
	called := false
	original := httpGet
	httpGet = func(_ context.Context, _ string, _ time.Duration) ([]byte, error) {
		called = true
		return []byte(sampleXML), nil
	}
	defer func() { httpGet = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP: net.IPv4(192, 168, 1, 100),
		Extras: map[string]any{
			"ssdp.location": "http://192.168.1.100:49152/description.xml",
			"upnp.model":    "ExistingModel",
		},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if called {
		t.Error("httpGet should not be called when upnp.model already exists")
	}
	if dev.Extras["upnp.model"] != "ExistingModel" {
		t.Error("should not overwrite existing upnp.model")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectHTTPError(t *testing.T) {
	original := httpGet
	httpGet = func(_ context.Context, _ string, _ time.Duration) ([]byte, error) {
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { httpGet = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 100),
		Extras: map[string]any{"ssdp.location": "http://192.168.1.100:49152/description.xml"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() should not return error on HTTP failure, got: %v", err)
	}

	if dev.HasExtra("upnp.model") {
		t.Error("should not set extras on HTTP error")
	}
}

func TestParseDeviceDescription(t *testing.T) {
	desc, err := parseDeviceDescription([]byte(sampleXML))
	if err != nil {
		t.Fatalf("parseDeviceDescription() error: %v", err)
	}

	if desc.Device.FriendlyName != "Living Room TV" {
		t.Errorf("FriendlyName = %q, want %q", desc.Device.FriendlyName, "Living Room TV")
	}
	if desc.Device.Manufacturer != "Samsung" {
		t.Errorf("Manufacturer = %q, want %q", desc.Device.Manufacturer, "Samsung")
	}
	if desc.Device.ModelName != "UN55NU8000" {
		t.Errorf("ModelName = %q, want %q", desc.Device.ModelName, "UN55NU8000")
	}
	if desc.Device.ModelDescription != "Smart TV" {
		t.Errorf("ModelDescription = %q, want %q", desc.Device.ModelDescription, "Smart TV")
	}
	if desc.Device.SerialNumber != "ABC123" {
		t.Errorf("SerialNumber = %q, want %q", desc.Device.SerialNumber, "ABC123")
	}
}

func TestParseDeviceDescriptionInvalid(t *testing.T) {
	_, err := parseDeviceDescription([]byte("not xml"))
	if err == nil {
		t.Error("expected error for invalid XML")
	}
}

func TestLooksLikeHostname(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"Living Room TV", true},
		{"my-server", true},
		{"12345", false},
		{"", false},
		{"X", false},
		{"TV", true},
	}

	for _, tt := range tests {
		got := looksLikeHostname(tt.name)
		if got != tt.want {
			t.Errorf("looksLikeHostname(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
