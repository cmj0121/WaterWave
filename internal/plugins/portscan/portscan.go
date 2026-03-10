package portscan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Port defines a port number and its common service name.
type Port struct {
	Number int
	Name   string
}

// DefaultPorts are the common ports to scan.
var DefaultPorts = []Port{
	{22, "ssh"},
	{53, "dns"},
	{80, "http"},
	{443, "https"},
	{445, "smb"},
	{631, "ipp"},
	{3389, "rdp"},
	{5353, "mdns"},
	{8080, "http-alt"},
	{8443, "https-alt"},
}

// Detector probes common TCP ports on each discovered device.
type Detector struct {
	Timeout time.Duration
	Ports   []Port // if nil, DefaultPorts is used
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "portscan",
		Priority: 40,
		Requires: []string{"ip"},
		Provides: []string{"ports"},
	}
}

// dialFunc is a function variable for testability.
var dialFunc = func(ctx context.Context, addr string, timeout time.Duration) error {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// Detect probes TCP ports on the device and records open ports in Extras.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = time.Second
	}

	ports := d.Ports
	if ports == nil {
		ports = DefaultPorts
	}

	ip := dev.IP.String()
	var mu sync.Mutex
	var openPorts []Port

	// Scan all ports concurrently.
	var wg sync.WaitGroup
	for _, p := range ports {
		wg.Add(1)
		go func(p Port) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			addr := fmt.Sprintf("%s:%d", ip, p.Number)
			if err := dialFunc(ctx, addr, timeout); err == nil {
				mu.Lock()
				openPorts = append(openPorts, p)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()

	if len(openPorts) == 0 {
		return nil
	}

	// Sort by port number for deterministic output.
	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].Number < openPorts[j].Number
	})

	// Build port strings like "22/ssh, 80/http".
	parts := make([]string, len(openPorts))
	for i, p := range openPorts {
		parts[i] = fmt.Sprintf("%d/%s", p.Number, p.Name)
	}

	if dev.Extras == nil {
		dev.Extras = make(map[string]any)
	}
	if _, ok := dev.Extras["open_ports"]; !ok {
		dev.Extras["open_ports"] = strings.Join(parts, ", ")
	}
	return nil
}
