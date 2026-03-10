package telnetbanner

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

	if meta.Name != "telnet-banner" {
		t.Errorf("name = %q, want %q", meta.Name, "telnet-banner")
	}
	if meta.Priority != 46 {
		t.Errorf("priority = %d, want %d", meta.Priority, 46)
	}
	if len(meta.Requires) != 1 || meta.Requires[0] != "ip" {
		t.Errorf("requires = %v, want [ip]", meta.Requires)
	}
	if len(meta.Provides) != 1 || meta.Provides[0] != "telnet-banner" {
		t.Errorf("provides = %v, want [telnet-banner]", meta.Provides)
	}
}

func TestDetectWithBanner(t *testing.T) {
	original := dialFunc
	// Simulate telnet server sending IAC sequences followed by a banner.
	iacSeq := []byte{0xFF, 0xFD, 0x18, 0xFF, 0xFD, 0x01} // IAC DO TERMINAL-TYPE, IAC DO ECHO
	banner := append(iacSeq, []byte("Welcome to RouterOS\r\n")...)
	dialFunc = func(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
		return &mockConn{data: banner}, nil
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{IP: net.IPv4(192, 168, 1, 1)}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	got, ok := dev.Extras["telnet.banner"]
	if !ok {
		t.Fatal("expected telnet.banner in Extras")
	}
	if got != "Welcome to RouterOS" {
		t.Errorf("telnet.banner = %q, want %q", got, "Welcome to RouterOS")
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
		t.Error("expected nil Extras when telnet connection fails")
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
		return &mockConn{data: []byte("New Banner\r\n")}, nil
	}
	defer func() { dialFunc = original }()

	d := &Detector{Timeout: time.Second}
	dev := &device.Device{
		IP:     net.IPv4(192, 168, 1, 1),
		Extras: map[string]any{"telnet.banner": "Old Banner"},
	}

	if err := d.Detect(context.Background(), dev); err != nil {
		t.Fatalf("Detect() error: %v", err)
	}

	if dev.Extras["telnet.banner"] != "Old Banner" {
		t.Error("should not overwrite existing telnet.banner")
	}
}

func TestStripIAC(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{
			name:  "no IAC sequences",
			input: []byte("plain text"),
			want:  "plain text",
		},
		{
			name:  "single IAC sequence",
			input: []byte{0xFF, 0xFD, 0x18, 'H', 'i'},
			want:  "Hi",
		},
		{
			name:  "multiple IAC sequences",
			input: []byte{0xFF, 0xFD, 0x18, 0xFF, 0xFB, 0x01, 0xFF, 0xFD, 0x03, 'O', 'K'},
			want:  "OK",
		},
		{
			name:  "IAC between text",
			input: []byte{'A', 0xFF, 0xFD, 0x01, 'B'},
			want:  "AB",
		},
		{
			name:  "incomplete IAC at end",
			input: []byte{'A', 0xFF, 0xFD},
			want:  "A\xff\xfd",
		},
		{
			name:  "empty input",
			input: []byte{},
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := string(stripIAC(tt.input))
			if got != tt.want {
				t.Errorf("stripIAC() = %q, want %q", got, tt.want)
			}
		})
	}
}
