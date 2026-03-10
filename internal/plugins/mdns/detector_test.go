package mdns

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xrspace/waterwave/internal/device"
)

func TestServiceDetectorMetadata(t *testing.T) {
	d := &ServiceDetector{}
	meta := d.Metadata()

	if meta.Name != "mdns-services" {
		t.Errorf("name = %q, want %q", meta.Name, "mdns-services")
	}
	if meta.Priority != 30 {
		t.Errorf("priority = %d, want %d", meta.Priority, 30)
	}
}

func TestServiceDetectorWithMock(t *testing.T) {
	original := queryServices
	queryServices = func(_ context.Context, _ net.IP, _ time.Duration) []string {
		return []string{"_ssh._tcp", "_http._tcp"}
	}
	defer func() { queryServices = original }()

	d := &ServiceDetector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 42)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	svc, ok := dev.Extras["mdns.services"]
	if !ok {
		t.Fatal("expected mdns.services in Extras")
	}
	s := svc.(string)
	if s == "" {
		t.Error("expected non-empty services string")
	}
}

func TestServiceDetectorNoServices(t *testing.T) {
	original := queryServices
	queryServices = func(_ context.Context, _ net.IP, _ time.Duration) []string {
		return nil
	}
	defer func() { queryServices = original }()

	d := &ServiceDetector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 42)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when no services found")
	}
}

func TestServiceDetectorNilIP(t *testing.T) {
	d := &ServiceDetector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestServiceDetectorDoesNotOverwrite(t *testing.T) {
	original := queryServices
	queryServices = func(_ context.Context, _ net.IP, _ time.Duration) []string {
		return []string{"_ssh._tcp"}
	}
	defer func() { queryServices = original }()

	d := &ServiceDetector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 42),
		Extras: map[string]any{"mdns.services": "_http._tcp"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["mdns.services"] != "_http._tcp" {
		t.Error("should not overwrite existing mdns.services")
	}
}

func TestExtractServiceType(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"_http._tcp.local.", "_http._tcp"},
		{"_ssh._tcp.local.", "_ssh._tcp"},
		{"_ipp._tcp.local", "_ipp._tcp"},
		{"myhost.local.", ""},
		{"_services._dns-sd._udp.local.", "_services._dns-sd"},
		{"", ""},
	}

	for _, tt := range tests {
		got := extractServiceType(tt.name)
		if got != tt.want {
			t.Errorf("extractServiceType(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestParseServiceTypesFromResponse(t *testing.T) {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  mustName("_http._tcp.local."),
					Type:  dnsmessage.TypePTR,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.PTRResource{
					PTR: mustName("myserver._http._tcp.local."),
				},
			},
		},
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	services := parseServiceTypes(data)
	if len(services) != 1 || services[0] != "_http._tcp" {
		t.Errorf("services = %v, want [_http._tcp]", services)
	}
}
