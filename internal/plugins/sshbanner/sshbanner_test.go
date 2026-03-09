package sshbanner_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugins/sshbanner"
)

// mockConn implements net.Conn for testing.
type mockConn struct {
	data   []byte
	closed bool
}

func (c *mockConn) Read(b []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := copy(b, c.data)
	c.data = c.data[n:]
	return n, nil
}

func (c *mockConn) Write(b []byte) (int, error)        { return len(b), nil }
func (c *mockConn) Close() error                        { c.closed = true; return nil }
func (c *mockConn) LocalAddr() net.Addr                 { return &net.TCPAddr{} }
func (c *mockConn) RemoteAddr() net.Addr                { return &net.TCPAddr{} }
func (c *mockConn) SetDeadline(_ time.Time) error       { return nil }
func (c *mockConn) SetReadDeadline(_ time.Time) error   { return nil }
func (c *mockConn) SetWriteDeadline(_ time.Time) error  { return nil }

func TestMetadata(t *testing.T) {
	d := &sshbanner.Detector{}
	meta := d.Metadata()

	if meta.Name != "ssh-banner" {
		t.Errorf("name = %q, want %q", meta.Name, "ssh-banner")
	}
	if meta.Priority != 45 {
		t.Errorf("priority = %d, want %d", meta.Priority, 45)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "ip" {
		t.Errorf("requires = %v, want [ip]", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "ssh-banner" {
		t.Errorf("provides = %v, want [ssh-banner]", meta.Provides)
	}
}

func TestDetectWithBanner(t *testing.T) {
	original := sshbanner.DialFunc
	sshbanner.DialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return &mockConn{data: []byte("SSH-2.0-OpenSSH_9.6\r\n")}, nil
	}
	defer func() { sshbanner.DialFunc = original }()

	d := &sshbanner.Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	banner, ok := dev.Extras["ssh.banner"]
	if !ok {
		t.Fatal("expected ssh.banner in Extras")
	}
	if banner != "SSH-2.0-OpenSSH_9.6" {
		t.Errorf("ssh.banner = %q, want %q", banner, "SSH-2.0-OpenSSH_9.6")
	}

	version, ok := dev.Extras["ssh.version"]
	if !ok {
		t.Fatal("expected ssh.version in Extras")
	}
	if version != "OpenSSH 9.6" {
		t.Errorf("ssh.version = %q, want %q", version, "OpenSSH 9.6")
	}
}

func TestDetectNoSSH(t *testing.T) {
	original := sshbanner.DialFunc
	sshbanner.DialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { sshbanner.DialFunc = original }()

	d := &sshbanner.Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when SSH connection fails")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &sshbanner.Detector{}
	dev := &device.Device{}

	err := d.Detect(context.Background(), dev)
	if err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	original := sshbanner.DialFunc
	sshbanner.DialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return &mockConn{data: []byte("SSH-2.0-OpenSSH_9.9\r\n")}, nil
	}
	defer func() { sshbanner.DialFunc = original }()

	d := &sshbanner.Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"ssh.banner": "SSH-2.0-OldVersion"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["ssh.banner"] != "SSH-2.0-OldVersion" {
		t.Error("should not overwrite existing ssh.banner")
	}
}

func TestParseVersion(t *testing.T) {
	tests := []struct {
		banner string
		want   string
	}{
		{"SSH-2.0-OpenSSH_9.6", "OpenSSH 9.6"},
		{"SSH-2.0-dropbear_2022.83", "Dropbear 2022.83"},
		{"SSH-2.0-libssh_0.10.6", "libssh 0.10.6"},
		{"SSH-1.99-Cisco-1.25", "Cisco 1.25"},
	}

	for _, tt := range tests {
		got := sshbanner.ParseVersion(tt.banner)
		if got != tt.want {
			t.Errorf("ParseVersion(%q) = %q, want %q", tt.banner, got, tt.want)
		}
	}
}
