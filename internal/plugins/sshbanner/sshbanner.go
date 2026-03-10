package sshbanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector grabs the SSH version banner from port 22.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "ssh-banner",
		Priority: 45,
		Requires: []string{"ip"},
		Provides: []string{"ssh-banner"},
	}
}

// dialFunc is a function variable for testability (same pattern as portscan).
var dialFunc = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", addr)
}

// Detect connects to port 22, reads the SSH banner, and stores it in Extras.
// Note: this detector does not contribute to dev.Hostnames. SSH banners rarely
// contain the server's hostname — the optional comment field after the software
// version is almost never populated with one. Reverse DNS lookups are handled
// by the dedicated DNS detector instead.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	// Don't overwrite existing banner.
	if dev.Extras != nil {
		if _, ok := dev.Extras["ssh.banner"]; ok {
			return nil
		}
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	addr := fmt.Sprintf("%s:22", dev.IP.String())
	conn, err := dialFunc(ctx, addr, timeout)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	// Set a read deadline so we don't block forever.
	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	// Read at most 256 bytes.
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return nil
	}

	// Trim to first newline.
	banner := string(buf[:n])
	if idx := strings.IndexAny(banner, "\r\n"); idx >= 0 {
		banner = banner[:idx]
	}
	banner = strings.TrimSpace(banner)

	if banner == "" {
		return nil
	}

	if dev.Extras == nil {
		dev.Extras = make(map[string]any)
	}
	dev.Extras["ssh.banner"] = banner

	if ver := parseVersion(banner); ver != "" {
		dev.Extras["ssh.version"] = ver
	}

	return nil
}

// parseVersion extracts a cleaned version string from an SSH banner.
// For example, "SSH-2.0-OpenSSH_9.6" becomes "OpenSSH 9.6".
func parseVersion(banner string) string {
	// Banner format: SSH-<protoversion>-<softwareversion>[ SP comment]
	// We want the software version part.
	parts := strings.SplitN(banner, "-", 3)
	if len(parts) < 3 {
		return ""
	}
	software := parts[2]

	// Strip any trailing comment after a space.
	if idx := strings.Index(software, " "); idx >= 0 {
		software = software[:idx]
	}

	// Known software patterns: replace the separator with a space.
	// OpenSSH_9.6 → OpenSSH 9.6
	// dropbear_2022.83 → Dropbear 2022.83
	// libssh_0.10.6 → libssh 0.10.6
	// Cisco-1.25 → Cisco 1.25

	// Try underscore separator first, then dash.
	var name, version string
	if idx := strings.Index(software, "_"); idx >= 0 {
		name = software[:idx]
		version = software[idx+1:]
	} else if idx := strings.LastIndex(software, "-"); idx >= 0 {
		name = software[:idx]
		version = software[idx+1:]
	} else {
		return software
	}

	// Capitalize known names.
	switch strings.ToLower(name) {
	case "openssh":
		name = "OpenSSH"
	case "dropbear":
		name = "Dropbear"
	// libssh, Cisco, etc. keep their original case.
	}

	return name + " " + version
}
