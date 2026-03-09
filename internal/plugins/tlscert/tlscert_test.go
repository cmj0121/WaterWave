package tlscert_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugins/tlscert"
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
	d := &tlscert.Detector{}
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

	original := tlscert.TLSDial
	tlscert.TLSDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlscert.TLSDial = original }()

	d := &tlscert.Detector{Timeout: time.Second}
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
}

func TestDetectNoTLS(t *testing.T) {
	original := tlscert.TLSDial
	tlscert.TLSDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { tlscert.TLSDial = original }()

	d := &tlscert.Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when no TLS connection")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &tlscert.Detector{}
	dev := &device.Device{}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	expiry := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	cert := fakeCert("new.local", "New CA", []string{"new.local"}, expiry)

	original := tlscert.TLSDial
	tlscert.TLSDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlscert.TLSDial = original }()

	d := &tlscert.Detector{Timeout: time.Second}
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

	original := tlscert.TLSDial
	tlscert.TLSDial = func(_ context.Context, _ string, _ time.Duration) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
		}, nil
	}
	defer func() { tlscert.TLSDial = original }()

	d := &tlscert.Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	want := "multi.local,alt1.local,alt2.local"
	if got := dev.Extras["tls.san"]; got != want {
		t.Errorf("tls.san = %q, want %q", got, want)
	}
}

func TestDetectTriesMultiplePorts(t *testing.T) {
	expiry := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	cert := fakeCert("fallback.local", "Test CA", []string{"fallback.local"}, expiry)

	var calls []string
	original := tlscert.TLSDial
	tlscert.TLSDial = func(_ context.Context, addr string, _ time.Duration) (*tls.ConnectionState, error) {
		calls = append(calls, addr)
		if addr == "192.168.1.1:8443" {
			return &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{cert},
			}, nil
		}
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { tlscert.TLSDial = original }()

	d := &tlscert.Detector{Timeout: time.Second}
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
