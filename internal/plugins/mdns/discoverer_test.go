package mdns

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDiscovererMetadata(t *testing.T) {
	d := &Discoverer{}
	meta := d.Metadata()

	if meta.Name != "mdns" {
		t.Errorf("name = %q, want %q", meta.Name, "mdns")
	}
	if meta.Priority != 30 {
		t.Errorf("priority = %d, want %d", meta.Priority, 30)
	}
}

func TestExtractLocalHostname(t *testing.T) {
	tests := []struct {
		fqdn string
		want string
	}{
		{"myhost.local.", "myhost.local"},
		{"myhost.local", "myhost.local"},
		{"printer.local.", "printer.local"},
		{"_http._tcp.local.", ""},
		{"_ssh._tcp.local", ""},
		{"My Printer._ipp._tcp.local.", ""},
		{"example.com.", ""},
		{"", ""},
	}

	for _, tt := range tests {
		got := extractLocalHostname(tt.fqdn)
		if got != tt.want {
			t.Errorf("extractLocalHostname(%q) = %q, want %q", tt.fqdn, got, tt.want)
		}
	}
}

func TestExtractInstanceName(t *testing.T) {
	tests := []struct {
		fqdn string
		want string
	}{
		// Standard instance names from PTR targets.
		{"John's iPhone._airplay._tcp.local.", "John's iPhone"},
		{"Living Room._homekit._tcp.local.", "Living Room"},
		{"My Printer._ipp._tcp.local.", "My Printer"},
		{"server._http._tcp.local.", "server"},
		{"DESKTOP-ABC._smb._tcp.local", "DESKTOP-ABC"},
		// Not instance names — should return empty.
		{"myhost.local.", ""},
		{"_http._tcp.local.", ""},
		{"_services._dns-sd._udp.local.", ""},
		{"example.com.", ""},
		{"", ""},
		// Edge: only two parts after removing .local.
		{"foo._tcp.local.", ""},
	}

	for _, tt := range tests {
		got := extractInstanceName(tt.fqdn)
		if got != tt.want {
			t.Errorf("extractInstanceName(%q) = %q, want %q", tt.fqdn, got, tt.want)
		}
	}
}

func TestBuildBrowseQuery(t *testing.T) {
	data, err := buildBrowseQuery()
	if err != nil {
		t.Fatalf("buildBrowseQuery() error: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty query")
	}
}

func TestBuildPTRQuery(t *testing.T) {
	data, err := buildPTRQuery("_http._tcp.local.")
	if err != nil {
		t.Fatalf("buildPTRQuery() error: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty query")
	}
}

func TestParseHostnamesEmpty(t *testing.T) {
	hostnames := parseHostnames(nil)
	if hostnames != nil {
		t.Errorf("expected nil for nil input, got %v", hostnames)
	}

	hostnames = parseHostnames([]byte{})
	if hostnames != nil {
		t.Errorf("expected nil for empty input, got %v", hostnames)
	}
}

func TestParseHostnamesFromPTRResponse(t *testing.T) {
	// Build a synthetic mDNS response with a PTR record pointing to "myprinter.local."
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  mustName("_ipp._tcp.local."),
					Type:  dnsmessage.TypePTR,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.PTRResource{
					PTR: mustName("myprinter.local."),
				},
			},
		},
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	hostnames := parseHostnames(data)
	found := false
	for _, h := range hostnames {
		if h == "myprinter.local" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected 'myprinter.local' in hostnames, got %v", hostnames)
	}
}

func TestParseHostnamesWithAdditional(t *testing.T) {
	// Build a response with a PTR answer and an A record in additionals.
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
					PTR: mustName("webserver.local."),
				},
			},
		},
		Additionals: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  mustName("nas.local."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 50}},
			},
		},
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	hostnames := parseHostnames(data)

	want := map[string]bool{"webserver.local": true, "nas.local": true}
	for _, h := range hostnames {
		delete(want, h)
	}
	if len(want) > 0 {
		t.Errorf("missing hostnames: %v (got %v)", want, hostnames)
	}
}

func TestParseHostnamesDeduplicates(t *testing.T) {
	// Same hostname in both answer and additional.
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  mustName("_ssh._tcp.local."),
					Type:  dnsmessage.TypePTR,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.PTRResource{
					PTR: mustName("myhost.local."),
				},
			},
		},
		Additionals: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  mustName("myhost.local."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 10}},
			},
		},
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	hostnames := parseHostnames(data)
	count := 0
	for _, h := range hostnames {
		if h == "myhost.local" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected myhost.local once, got %d times in %v", count, hostnames)
	}
}

func TestParseHostnamesInstanceAndHostnameCoexist(t *testing.T) {
	// A device advertising both a .local hostname and a service instance name
	// should have both in the hostnames list (they're different strings).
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
		Additionals: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  mustName("mydevice.local."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
				},
				Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 42}},
			},
		},
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack: %v", err)
	}

	hostnames := parseHostnames(data)
	want := map[string]bool{"Living Room": true, "mydevice.local": true}
	for _, h := range hostnames {
		delete(want, h)
	}
	if len(want) > 0 {
		t.Errorf("missing hostnames: %v (got %v)", want, hostnames)
	}
}

func TestParseHostnamesExtractsInstanceName(t *testing.T) {
	// PTR response: _airplay._tcp.local. -> "Living Room._airplay._tcp.local."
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

	hostnames := parseHostnames(data)
	found := false
	for _, h := range hostnames {
		if h == "Living Room" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected 'Living Room' instance name in hostnames, got %v", hostnames)
	}
}

func mustName(s string) dnsmessage.Name {
	n, err := dnsmessage.NewName(s)
	if err != nil {
		panic(err)
	}
	return n
}
