package tlscert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

// fakeCert builds a minimal *x509.Certificate for testing.
func fakeCert(cn, issuer string, sans []string, expiry time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject:  pkix.Name{CommonName: cn},
		Issuer:   pkix.Name{CommonName: issuer},
		DNSNames: sans,
		NotAfter: expiry,
	}
}

func TestMetadata(t *testing.T) {
	d := &Detector{}
	meta := d.Metadata()

	if meta.Name != "tls-cert" {
		t.Errorf("name = %q, want %q", meta.Name, "tls-cert")
	}
	if meta.Priority != 50 {
		t.Errorf("priority = %d, want %d", meta.Priority, 50)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "ip" {
		t.Errorf("requires = %v, want [ip]", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "tls-cert" {
		t.Errorf("provides = %v, want [tls-cert]", meta.Provides)
	}
}

func TestDetectWithCert(t *testing.T) {
	expiry := time.Date(2025, 1, 15, 0, 0, 0, 0, time.UTC)
	cert := fakeCert("mydevice.local", "My CA", []string{"mydevice.local"}, expiry)

	original := tlsDial
	tlsDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlsDial = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	checks := map[string]string{
		"tls.cn":     "mydevice.local",
		"tls.issuer": "My CA",
		"tls.san":    "mydevice.local",
		"tls.expiry": "2025-01-15",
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

	// Verify hostnames were contributed from the certificate.
	if len(dev.Hostnames) != 1 {
		t.Fatalf("Hostnames = %v, want [mydevice.local]", dev.Hostnames)
	}
	if dev.Hostnames[0] != "mydevice.local" {
		t.Errorf("Hostnames[0] = %q, want %q", dev.Hostnames[0], "mydevice.local")
	}
}

func TestDetectNoTLS(t *testing.T) {
	original := tlsDial
	tlsDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { tlsDial = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when no TLS connection")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	expiry := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	cert := fakeCert("new.local", "New CA", []string{"new.local"}, expiry)

	original := tlsDial
	tlsDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlsDial = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"tls.cn": "existing.local"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["tls.cn"] != "existing.local" {
		t.Error("should not overwrite existing tls.cn")
	}
}

func TestDetectMultipleSANs(t *testing.T) {
	expiry := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	cert := fakeCert("multi.local", "Test CA", []string{"multi.local", "alt1.local", "alt2.local"}, expiry)

	original := tlsDial
	tlsDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlsDial = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	want := "multi.local,alt1.local,alt2.local"
	if got := dev.Extras["tls.san"]; got != want {
		t.Errorf("tls.san = %q, want %q", got, want)
	}
}

func TestDetectSkipsIPSAN(t *testing.T) {
	cert := fakeCert("192.168.1.1", "Test CA", []string{"192.168.1.1"}, time.Now().Add(24*time.Hour))

	original := tlsDial
	tlsDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlsDial = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if len(dev.Hostnames) != 0 {
		t.Errorf("Hostnames = %v, want empty (IPs should not be added)", dev.Hostnames)
	}
}

func TestDetectSkipsWildcard(t *testing.T) {
	cert := fakeCert("*.example.com", "Test CA", []string{"*.example.com"}, time.Now().Add(24*time.Hour))

	original := tlsDial
	tlsDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlsDial = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(10, 0, 0, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if len(dev.Hostnames) != 0 {
		t.Errorf("Hostnames = %v, want empty (wildcards should not be added)", dev.Hostnames)
	}
}

func TestDetectTriesMultiplePorts(t *testing.T) {
	expiry := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	cert := fakeCert("fallback.local", "Test CA", []string{"fallback.local"}, expiry)

	var calls []string
	original := tlsDial
	tlsDial = func(_ context.Context, addr string, _ time.Duration) (*tls.ConnectionState, error) {
		calls = append(calls, addr)
		if addr == "192.168.1.1:8443" {
			return &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{cert},
			}, nil
		}
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { tlsDial = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if len(calls) < 2 {
		t.Fatalf("expected at least 2 calls, got %d", len(calls))
	}
	if calls[0] != "192.168.1.1:443" {
		t.Errorf("first call = %q, want 192.168.1.1:443", calls[0])
	}
	if calls[1] != "192.168.1.1:8443" {
		t.Errorf("second call = %q, want 192.168.1.1:8443", calls[1])
	}
	if dev.Extras["tls.cn"] != "fallback.local" {
		t.Errorf("tls.cn = %q, want %q", dev.Extras["tls.cn"], "fallback.local")
	}
}
