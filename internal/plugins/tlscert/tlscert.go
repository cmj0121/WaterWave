package tlscert

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Detector performs TLS handshakes to extract certificate information from devices.
type Detector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "tls-cert",
		Priority: 50,
		Requires: []string{"ip"},
		Provides: []string{"tls-cert"},
	}
}

// tlsDial is a function variable for testability.
var tlsDial = func(ctx context.Context, addr string, timeout time.Duration) (*tls.ConnectionState, error) {
	dialer := &tls.Dialer{
		Config: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // scanning LAN devices with self-signed certs
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("not a TLS connection")
	}

	state := tlsConn.ConnectionState()
	return &state, nil
}

// ports to probe for TLS certificates.
var probePorts = []int{443, 8443}

// Detect tries a TLS handshake on known ports and extracts certificate details.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	if dev.HasExtra("tls.cn") {
		return nil
	}

	ip := dev.IP.String()

	for _, port := range probePorts {
		if ctx.Err() != nil {
			return nil
		}

		addr := fmt.Sprintf("%s:%d", ip, port)
		state, err := tlsDial(ctx, addr, timeout)
		if err != nil || len(state.PeerCertificates) == 0 {
			continue
		}

		cert := state.PeerCertificates[0]

		dev.SetExtra("tls.cn", cert.Subject.CommonName)
		dev.SetExtra("tls.issuer", cert.Issuer.CommonName)
		dev.SetExtra("tls.san", strings.Join(cert.DNSNames, ","))
		dev.SetExtra("tls.expiry", cert.NotAfter.Format("2006-01-02"))

		// Contribute meaningful hostnames from the certificate.
		if isHostname(cert.Subject.CommonName) {
			dev.AddHostname(cert.Subject.CommonName)
		}
		for _, name := range cert.DNSNames {
			if isHostname(name) {
				dev.AddHostname(name)
			}
		}

		return nil
	}
	return nil
}

// isHostname returns true if s looks like a real hostname (not an IP, not empty,
// not a wildcard, and not "localhost").
func isHostname(s string) bool {
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return false
	}
	if strings.HasPrefix(s, "*") {
		return false
	}
	if strings.EqualFold(s, "localhost") {
		return false
	}
	return true
}
