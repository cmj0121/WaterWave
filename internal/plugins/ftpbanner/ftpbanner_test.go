package ftpbanner

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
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
	d := &Detector{}
	meta := d.Metadata()

	if meta.Name != "ftp-banner" {
		t.Errorf("name = %q, want %q", meta.Name, "ftp-banner")
	}
	if meta.Priority != 46 {
		t.Errorf("priority = %d, want %d", meta.Priority, 46)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "ip" {
		t.Errorf("requires = %v, want [ip]", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "ftp-banner" {
		t.Errorf("provides = %v, want [ftp-banner]", meta.Provides)
	}
}

func TestDetectWithBanner(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return &mockConn{data: []byte("220 ProFTPD 1.3.6 Server (My FTP) [192.168.1.1]\r\n")}, nil
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	banner, ok := dev.Extras["ftp.banner"]
	if !ok {
		t.Fatal("expected ftp.banner in Extras")
	}
	if banner != "220 ProFTPD 1.3.6 Server (My FTP) [192.168.1.1]" {
		t.Errorf("ftp.banner = %q, want %q", banner, "220 ProFTPD 1.3.6 Server (My FTP) [192.168.1.1]")
	}

	server, ok := dev.Extras["ftp.server"]
	if !ok {
		t.Fatal("expected ftp.server in Extras")
	}
	if server != "ProFTPD 1.3.6" {
		t.Errorf("ftp.server = %q, want %q", server, "ProFTPD 1.3.6")
	}
}

func TestDetectNoService(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras != nil {
		t.Error("expected nil Extras when FTP connection fails")
	}
}

func TestDetectNilIP(t *testing.T) {
	d := &Detector{}
	dev := &device.Device{}

	err := d.Detect(context.Background(), dev)
	if err != nil {
		t.Fatalf("Detect() error: %v", err)
	}
}

func TestDetectDoesNotOverwrite(t *testing.T) {
	original := dialFunc
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return &mockConn{data: []byte("220 NewServer 2.0\r\n")}, nil
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"ftp.banner": "220 OldServer 1.0"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["ftp.banner"] != "220 OldServer 1.0" {
		t.Error("should not overwrite existing ftp.banner")
	}
}

func TestParseFTPBanner(t *testing.T) {
	tests := []struct {
		banner string
		want   string
	}{
		{"220 ProFTPD 1.3.6 Server (My FTP) [192.168.1.1]", "ProFTPD 1.3.6"},
		{"220 vsftpd 3.0.5", "vsftpd 3.0.5"},
		{"220-vsftpd 3.0.3", "vsftpd 3.0.3"},
		{"220 (vsFTPd 3.0.3)", "vsFTPd 3.0.3"},
		{"220 Microsoft FTP Service", "Microsoft FTP Service"},
		{"220 Pure-FTPd Server (Ready)", "Pure-FTPd"},
		{"220", ""},
		{"220 ", ""},
		{"421 Service not available", ""},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.banner, func(t *testing.T) {
			got := parseFTPBanner(tt.banner)
			if got != tt.want {
				t.Errorf("parseFTPBanner(%q) = %q, want %q", tt.banner, got, tt.want)
			}
		})
	}
}
