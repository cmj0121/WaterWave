package telnetbanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector grabs the telnet banner from port 23.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "telnet-banner",
		Priority: 46,
		Requires: []string{"ip"},
		Provides: []string{"telnet-banner"},
	}
}

// dialFunc is a function variable for testability.
var dialFunc = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", addr)
}

// Detect connects to port 23, reads the telnet banner, and stores it in Extras.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	if dev.HasExtra("telnet.banner") {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	addr := fmt.Sprintf("%s:23", dev.IP.String())
	conn, err := dialFunc(ctx, addr, timeout)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return nil
	}

	// Strip telnet IAC negotiation sequences before parsing the banner.
	raw := stripIAC(buf[:n])

	banner := string(raw)
	if idx := strings.IndexAny(banner, "\r\n"); idx >= 0 {
		banner = banner[:idx]
	}
	banner = strings.TrimSpace(banner)

	if banner == "" {
		return nil
	}

	dev.SetExtra("telnet.banner", banner)

	return nil
}

// stripIAC removes telnet IAC negotiation sequences from raw data.
// Each IAC sequence is 3 bytes: 0xFF (IAC) + command + option.
func stripIAC(data []byte) []byte {
	const iac = 0xFF

	result := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		if data[i] == iac && i+2 < len(data) {
			i += 3 // skip IAC + command + option
			continue
		}
		result = append(result, data[i])
		i++
	}
	return result
}
