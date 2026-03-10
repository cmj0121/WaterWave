package ftpbanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector grabs the FTP greeting banner from port 21.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "ftp-banner",
		Priority: 46,
		Requires: []string{"ip"},
		Provides: []string{"ftp-banner"},
	}
}

// dialFunc is a function variable for testability.
var dialFunc = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", addr)
}

// Detect connects to port 21, reads the FTP greeting, and stores it in Extras.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	if dev.HasExtra("ftp.banner") {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	addr := fmt.Sprintf("%s:21", dev.IP.String())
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

	banner := string(buf[:n])
	if idx := strings.IndexAny(banner, "\r\n"); idx >= 0 {
		banner = banner[:idx]
	}
	banner = strings.TrimSpace(banner)

	if banner == "" {
		return nil
	}

	dev.SetExtra("ftp.banner", banner)

	if server := parseFTPBanner(banner); server != "" {
		dev.SetExtra("ftp.server", server)
	}

	return nil
}

// parseFTPBanner extracts the server software string from an FTP 220 greeting.
// For example, "220 ProFTPD 1.3.6 Server (My FTP) [192.168.1.1]" yields
// "ProFTPD 1.3.6".
func parseFTPBanner(banner string) string {
	// FTP greetings start with "220 " or "220-" for multi-line.
	if !strings.HasPrefix(banner, "220") {
		return ""
	}

	// Strip the status code and separator.
	rest := banner[3:]
	if len(rest) == 0 {
		return ""
	}
	if rest[0] == ' ' || rest[0] == '-' {
		rest = rest[1:]
	}
	rest = strings.TrimSpace(rest)

	if rest == "" {
		return ""
	}

	// Common patterns:
	//   "ProFTPD 1.3.6 Server (desc) [ip]"  → "ProFTPD 1.3.6"
	//   "vsftpd 3.0.5"                       → "vsftpd 3.0.5"
	//   "(vsFTPd 3.0.3)"                     → "vsFTPd 3.0.3"
	//   "Microsoft FTP Service"              → "Microsoft FTP Service"

	// Strip parenthesized wrapper like "(vsFTPd 3.0.3)".
	if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
		rest = rest[1 : len(rest)-1]
	}

	// If "Server" appears, take everything before it as the software version.
	if idx := strings.Index(rest, " Server"); idx >= 0 {
		return strings.TrimSpace(rest[:idx])
	}

	// Otherwise return the whole rest as the server identifier.
	return rest
}
