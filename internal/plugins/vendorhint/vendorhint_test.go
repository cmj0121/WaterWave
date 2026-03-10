package vendorhint_test

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugins/vendorhint"
)

func TestMetadata(t *testing.T) {
	d := &vendorhint.Detector{}
	m := d.Metadata()
	if m.Name != "vendor-hint" {
		t.Errorf("name = %q, want vendor-hint", m.Name)
	}
	if m.Priority != 90 {
		t.Errorf("priority = %d, want 90", m.Priority)
	}
}

func TestSkipsWhenVendorAlreadySet(t *testing.T) {
	d := &vendorhint.Detector{}
	dev := &device.Device{
		IP:     net.IPv4(10, 0, 0, 1),
		Vendor: "Existing",
		Extras: map[string]any{"os": "macOS"},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Vendor != "Existing" {
		t.Errorf("vendor changed to %q, should stay Existing", dev.Vendor)
	}
}

func TestMdnsServiceHint(t *testing.T) {
	tests := []struct {
		service string
		want    string
	}{
		{"_airplay._tcp", "Apple"},
		{"_googlecast._tcp", "Google"},
		{"_amzn-wplay._tcp", "Amazon"},
		{"_sonos._tcp", "Sonos"},
	}
	for _, tt := range tests {
		d := &vendorhint.Detector{}
		dev := &device.Device{
			IP:     net.IPv4(10, 0, 0, 1),
			Extras: map[string]any{"mdns.services": tt.service},
		}
		if err := d.Detect(context.Background(), dev); err != nil {
			t.Fatal(err)
		}
		if dev.Vendor != tt.want {
			t.Errorf("service %q: vendor = %q, want %q", tt.service, dev.Vendor, tt.want)
		}
	}
}

func TestHttpTitleHint(t *testing.T) {
	tests := []struct {
		title string
		want  string
	}{
		{"Synology DiskStation", "Synology"},
		{"MikroTik RouterOS", "MikroTik"},
		{"UniFi Network Controller", "Ubiquiti"},
		{"NETGEAR Router", "NETGEAR"},
		{"QNAP NAS", "QNAP"},
	}
	for _, tt := range tests {
		d := &vendorhint.Detector{}
		dev := &device.Device{
			IP:     net.IPv4(10, 0, 0, 1),
			Extras: map[string]any{"http.title": tt.title},
		}
		if err := d.Detect(context.Background(), dev); err != nil {
			t.Fatal(err)
		}
		if dev.Vendor != tt.want {
			t.Errorf("title %q: vendor = %q, want %q", tt.title, dev.Vendor, tt.want)
		}
	}
}

func TestOsHint(t *testing.T) {
	tests := []struct {
		os   string
		want string
	}{
		{"macOS", "Apple"},
		{"Windows", "Microsoft"},
		{"iOS", "Apple"},
	}
	for _, tt := range tests {
		d := &vendorhint.Detector{}
		dev := &device.Device{
			IP:     net.IPv4(10, 0, 0, 1),
			Extras: map[string]any{"os": tt.os},
		}
		if err := d.Detect(context.Background(), dev); err != nil {
			t.Fatal(err)
		}
		if dev.Vendor != tt.want {
			t.Errorf("os %q: vendor = %q, want %q", tt.os, dev.Vendor, tt.want)
		}
	}
}

func TestNoHintAvailable(t *testing.T) {
	d := &vendorhint.Detector{}
	dev := &device.Device{
		IP:     net.IPv4(10, 0, 0, 1),
		Extras: map[string]any{},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Vendor != "" {
		t.Errorf("vendor = %q, want empty", dev.Vendor)
	}
}

func TestNilExtras(t *testing.T) {
	d := &vendorhint.Detector{}
	dev := &device.Device{
		IP: net.IPv4(10, 0, 0, 1),
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Vendor != "" {
		t.Errorf("vendor = %q, want empty", dev.Vendor)
	}
}

func TestMdnsPriorityOverHttpTitle(t *testing.T) {
	d := &vendorhint.Detector{}
	dev := &device.Device{
		IP: net.IPv4(10, 0, 0, 1),
		Extras: map[string]any{
			"mdns.services": "_airplay._tcp",
			"http.title":    "NETGEAR Router",
		},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Vendor != "Apple" {
		t.Errorf("vendor = %q, want Apple (mDNS should take priority)", dev.Vendor)
	}
}

func TestHttpTitlePriorityOverOs(t *testing.T) {
	d := &vendorhint.Detector{}
	dev := &device.Device{
		IP: net.IPv4(10, 0, 0, 1),
		Extras: map[string]any{
			"http.title": "Synology DiskStation",
			"os":         "macOS",
		},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Vendor != "Synology" {
		t.Errorf("vendor = %q, want Synology (HTTP title should take priority over OS)", dev.Vendor)
	}
}

func TestNonStringExtrasIgnored(t *testing.T) {
	d := &vendorhint.Detector{}
	dev := &device.Device{
		IP: net.IPv4(10, 0, 0, 1),
		Extras: map[string]any{
			"mdns.services": 12345,
			"http.title":    []byte("Synology"),
			"os":            true,
		},
	}
	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatal(err)
	}
	if dev.Vendor != "" {
		t.Errorf("vendor = %q, want empty when extras are non-string types", dev.Vendor)
	}
}
