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
	original := queryServicesWithName
	queryServicesWithName = func(_ context.Context, _ net.IP, _ time.Duration) serviceResult {
		return serviceResult{services: []string{"_ssh._tcp", "_http._tcp"}}
	}
	defer func() { queryServicesWithName = original }()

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

func TestServiceDetectorExtractsName(t *testing.T) {
	original := queryServicesWithName
	queryServicesWithName = func(_ context.Context, _ net.IP, _ time.Duration) serviceResult {
		return serviceResult{
			services: []string{"_airplay._tcp"},
			name:     "John's iPhone",
		}
	}
	defer func() { queryServicesWithName = original }()

	d := &ServiceDetector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 42)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["mdns.name"] != "John's iPhone" {
		t.Errorf("mdns.name = %v, want %q", dev.Extras["mdns.name"], "John's iPhone")
	}
	found := false
	for _, h := range dev.Hostnames {
		if h == "John's iPhone" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected hostname 'John's iPhone', got %v", dev.Hostnames)
	}
}

func TestServiceDetectorNoServices(t *testing.T) {
	original := queryServicesWithName
	queryServicesWithName = func(_ context.Context, _ net.IP, _ time.Duration) serviceResult {
		return serviceResult{}
	}
	defer func() { queryServicesWithName = original }()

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
	original := queryServicesWithName
	queryServicesWithName = func(_ context.Context, _ net.IP, _ time.Duration) serviceResult {
		return serviceResult{
			services: []string{"_ssh._tcp"},
			name:     "New Name",
		}
	}
	defer func() { queryServicesWithName = original }()

	d := &ServiceDetector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 42),
		Extras: map[string]any{"mdns.services": "_http._tcp", "mdns.name": "Old Name"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["mdns.services"] != "_http._tcp" {
		t.Error("should not overwrite existing mdns.services")
	}
	if dev.Extras["mdns.name"] != "Old Name" {
		t.Error("should not overwrite existing mdns.name")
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

func TestParseServiceTypesAndNamesFromResponse(t *testing.T) {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  mustName("_airplay._tcp.local."),
					Type:  dnsmessage.TypePTR,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.PTRResource{
					PTR: mustName("Living Room._airplay._tcp.local."),
				},
			},
		},
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	services, names := parseServiceTypesAndNames(data)
	if len(services) != 1 || services[0] != "_airplay._tcp" {
		t.Errorf("services = %v, want [_airplay._tcp]", services)
	}
	if len(names) != 1 || names[0] != "Living Room" {
		t.Errorf("names = %v, want [Living Room]", names)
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

	services, names := parseServiceTypesAndNames(data)
	if len(services) != 1 || services[0] != "_http._tcp" {
		t.Errorf("services = %v, want [_http._tcp]", services)
	}
	if len(names) != 1 || names[0] != "myserver" {
		t.Errorf("names = %v, want [myserver]", names)
	}
}
