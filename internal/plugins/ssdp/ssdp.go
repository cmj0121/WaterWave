package ssdp

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
)

// SSDP multicast address and port.
var ssdpAddr = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}

// listenUDP is a function variable for testability.
var listenUDP = net.ListenUDP

// Discoverer implements SSDP/UPnP-based device discovery.
type Discoverer struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "ssdp",
		Priority: 25,
		Requires: []string{"none"},
		Provides: []string{"ip", "hostname"},
	}
}

// mSearchRequest is the M-SEARCH message sent to the SSDP multicast address.
const mSearchRequest = "M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n" +
	"ST: ssdp:all\r\n" +
	"\r\n"

// Scan sends an SSDP M-SEARCH multicast and collects responses from the local network.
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

	if _, err := conn.WriteToUDP([]byte(mSearchRequest), ssdpAddr); err != nil {
		return err
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))

	seen := make(map[string]bool)
	buf := make([]byte, 4096)

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return nil
			}
			return nil
		}

		ip := src.IP.To4()
		if ip == nil || !subnet.Contains(ip) {
			continue
		}

		ipStr := ip.String()
		if seen[ipStr] {
			continue
		}
		seen[ipStr] = true

		headers := parseResponse(buf[:n])
		location := headers.Get("Location")
		server := headers.Get("Server")

		var hostnames []string
		if host := parseLocationHost(location); host != "" {
			hostnames = append(hostnames, host)
		}

		extras := make(map[string]any)
		if server != "" {
			extras["ssdp.server"] = server
		}
		if location != "" {
			extras["ssdp.location"] = location
		}

		results <- device.Device{
			IP:           engine.DupIP(ip),
			Hostnames:    hostnames,
			DiscoveredBy: []string{"ssdp"},
			Extras:       extras,
		}
	}
}

// parseResponse parses an SSDP HTTP response and returns the headers.
func parseResponse(data []byte) http.Header {
	// Prepend a fake status line if the response doesn't look like HTTP
	// so that http.ReadResponse can parse it.
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(data))), nil)
	if err != nil {
		return http.Header{}
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.Header
}

// parseLocationHost extracts the hostname (without port) from a LOCATION URL.
func parseLocationHost(location string) string {
	if location == "" {
		return ""
	}
	u, err := url.Parse(location)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	// Only return non-IP hostnames.
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}
