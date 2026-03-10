package dhcplease

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Discoverer reads DHCP lease files to discover devices that may be offline
// but have recent leases. Works on Linux (ISC dhcpd) and macOS (bootpd).
type Discoverer struct {
	LeaseFile string // override; auto-detected if empty
}

func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "dhcp-lease",
		Priority: 40,
		Requires: []string{"none"},
		Provides: []string{"ip", "mac", "hostname"},
	}
}

// defaultLeaseFile returns the platform-specific DHCP lease file path.
func defaultLeaseFile() string {
	if runtime.GOOS == "darwin" {
		return "/var/db/dhcpd_leases"
	}
	return "/var/lib/dhcp/dhcpd.leases"
}

// readFile is a function variable for testability.
var readFile = os.ReadFile

// Scan parses the DHCP lease file and emits devices within the target subnet.
func (d *Discoverer) Scan(_ context.Context, subnet net.IPNet, results chan<- device.Device) error {
	path := d.LeaseFile
	if path == "" {
		path = defaultLeaseFile()
	}

	data, err := readFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil // no lease file — not an error
		}
		return err
	}

	leases := parseLeases(string(data))

	for _, l := range leases {
		ip := net.ParseIP(l.ip)
		if ip == nil || !subnet.Contains(ip) {
			continue
		}

		dev := device.Device{
			IP:           engine.DupIP(ip.To4()),
			DiscoveredBy: []string{"dhcp-lease"},
		}
		if l.mac != "" {
			mac, err := net.ParseMAC(l.mac)
			if err == nil {
				dev.MAC = mac
			}
		}
		if l.hostname != "" {
			dev.Hostnames = []string{l.hostname}
		}
		results <- dev
	}

	return nil
}

type lease struct {
	ip       string
	mac      string
	hostname string
}

// parseLeases handles both ISC dhcpd format and macOS bootpd format.
func parseLeases(data string) []lease {
	// Try ISC format first (has "lease" keyword).
	if strings.Contains(data, "lease ") && strings.Contains(data, "hardware ethernet") {
		return parseISCLeases(data)
	}
	// Try macOS bootpd plist-style format.
	if strings.Contains(data, "ip_address") || strings.Contains(data, "hw_address") {
		return parseMacOSLeases(data)
	}
	return nil
}

// ISC dhcpd format:
//
//	lease 192.168.1.10 {
//	  hardware ethernet aa:bb:cc:dd:ee:ff;
//	  client-hostname "myhost";
//	}
var (
	reISCLease    = regexp.MustCompile(`lease\s+([\d.]+)\s*\{`)
	reISCMAC      = regexp.MustCompile(`hardware\s+ethernet\s+([\da-fA-F:]+)\s*;`)
	reISCHostname = regexp.MustCompile(`client-hostname\s+"([^"]+)"`)
)

func parseISCLeases(data string) []lease {
	// Use a map to keep the last (newest) lease per IP.
	byIP := make(map[string]lease)
	var order []string

	blocks := strings.Split(data, "lease ")
	for _, block := range blocks {
		if m := reISCLease.FindStringSubmatch("lease " + block); m != nil {
			ip := m[1]
			l := lease{ip: ip}
			if m := reISCMAC.FindStringSubmatch(block); m != nil {
				l.mac = m[1]
			}
			if m := reISCHostname.FindStringSubmatch(block); m != nil {
				l.hostname = m[1]
			}
			if _, exists := byIP[ip]; !exists {
				order = append(order, ip)
			}
			byIP[ip] = l
		}
	}

	leases := make([]lease, 0, len(order))
	for _, ip := range order {
		leases = append(leases, byIP[ip])
	}
	return leases
}

// macOS bootpd format (/var/db/dhcpd_leases):
//
//	{
//	  ip_address=192.168.1.10
//	  hw_address=1,aa:bb:cc:dd:ee:ff
//	  name=myhost
//	}
func parseMacOSLeases(data string) []lease {
	byIP := make(map[string]lease)
	var order []string

	scanner := bufio.NewScanner(strings.NewReader(data))
	var current lease
	inBlock := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if line == "{" {
			inBlock = true
			current = lease{}
			continue
		}
		if line == "}" {
			if inBlock && current.ip != "" {
				if _, exists := byIP[current.ip]; !exists {
					order = append(order, current.ip)
				}
				byIP[current.ip] = current
			}
			inBlock = false
			continue
		}

		if !inBlock {
			continue
		}

		if strings.HasPrefix(line, "ip_address=") {
			current.ip = strings.TrimPrefix(line, "ip_address=")
		} else if strings.HasPrefix(line, "hw_address=") {
			// Format: "1,aa:bb:cc:dd:ee:ff" — strip the type prefix.
			val := strings.TrimPrefix(line, "hw_address=")
			if idx := strings.Index(val, ","); idx >= 0 {
				val = val[idx+1:]
			}
			current.mac = val
		} else if strings.HasPrefix(line, "name=") {
			current.hostname = strings.TrimPrefix(line, "name=")
		}
	}

	leases := make([]lease, 0, len(order))
	for _, ip := range order {
		leases = append(leases, byIP[ip])
	}
	return leases
}
