package wsd

import (
	"context"
	"crypto/rand"
	"encoding/xml"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
)

// WS-Discovery multicast address and port.
var wsdAddr = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702}

// listenUDP is a function variable for testability.
var listenUDP = net.ListenUDP

// Discoverer implements WS-Discovery-based device discovery.
type Discoverer struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "wsd",
		Priority: 26,
		Requires: []string{"none"},
		Provides: []string{"ip", "hostname"},
	}
}

// newUUID generates a random UUID v4 string.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// probeMessage returns a WS-Discovery Probe SOAP/XML message with a unique message ID.
func probeMessage() string {
	return `<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
               xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <soap:Header>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>
    <wsa:MessageID>urn:uuid:` + newUUID() + `</wsa:MessageID>
  </soap:Header>
  <soap:Body>
    <wsd:Probe/>
  </soap:Body>
</soap:Envelope>`
}

// probeMatch represents a single ProbeMatch element from a WS-Discovery response.
type probeMatch struct {
	XAddrs string `xml:"http://schemas.xmlsoap.org/ws/2005/04/discovery XAddrs"`
	Types  string `xml:"http://schemas.xmlsoap.org/ws/2005/04/discovery Types"`
}

// probeMatchEnvelope represents the SOAP envelope of a WS-Discovery ProbeMatch response.
type probeMatchEnvelope struct {
	XMLName xml.Name `xml:"http://www.w3.org/2003/05/soap-envelope Envelope"`
	Body    struct {
		ProbeMatches struct {
			Matches []probeMatch `xml:"http://schemas.xmlsoap.org/ws/2005/04/discovery ProbeMatch"`
		} `xml:"http://schemas.xmlsoap.org/ws/2005/04/discovery ProbeMatches"`
	} `xml:"http://www.w3.org/2003/05/soap-envelope Body"`
}

// Scan sends a WS-Discovery Probe multicast and collects ProbeMatch responses.
func (d *Discoverer) Scan(ctx context.Context, subnet net.IPNet, results chan<- device.Device) error {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}

	conn, err := listenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.WriteToUDP([]byte(probeMessage()), wsdAddr); err != nil {
		return err
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	seen := make(map[string]bool)
	buf := make([]byte, 8192)

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return nil
			}
			return nil
		}

		matches := parseProbeMatch(buf[:n])
		for _, m := range matches {
			addrs := strings.Fields(m.XAddrs)
			for _, addr := range addrs {
				ip, hostname := extractIPAndHost(ctx, addr)
				if ip == nil || !subnet.Contains(ip) {
					continue
				}

				ipStr := ip.String()
				if seen[ipStr] {
					continue
				}
				seen[ipStr] = true

				var hostnames []string
				if hostname != "" {
					hostnames = append(hostnames, hostname)
				}

				extras := make(map[string]any)
				if m.Types != "" {
					extras["wsd.types"] = m.Types
				}

				results <- device.Device{
					IP:           engine.DupIP(ip),
					Hostnames:    hostnames,
					DiscoveredBy: []string{"wsd"},
					Extras:       extras,
				}
			}
		}
	}
}

// parseProbeMatch parses a WS-Discovery ProbeMatch XML response.
func parseProbeMatch(data []byte) []probeMatch {
	var env probeMatchEnvelope
	if err := xml.Unmarshal(data, &env); err != nil {
		return nil
	}
	return env.Body.ProbeMatches.Matches
}

// resolveHost wraps DNS lookup for testability.
var resolveHost = func(ctx context.Context, host string) ([]net.IP, error) {
	r := &net.Resolver{}
	addrs, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, len(addrs))
	for i, a := range addrs {
		ips[i] = a.IP
	}
	return ips, nil
}

// extractIPAndHost parses an XAddrs URL and returns the IP address and hostname (if any).
// If the host portion is an IP address, hostname is empty.
// If the host portion is a domain name, the IP is resolved and hostname is returned.
func extractIPAndHost(ctx context.Context, xaddr string) (net.IP, string) {
	u, err := url.Parse(xaddr)
	if err != nil {
		return nil, ""
	}
	host := u.Hostname()
	if host == "" {
		return nil, ""
	}

	ip := net.ParseIP(host)
	if ip != nil {
		return ip.To4(), ""
	}

	// Host is a hostname, not an IP. Resolve with context timeout.
	ips, err := resolveHost(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, ""
	}
	return ips[0].To4(), host
}
