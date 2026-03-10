package mdns

import (
	"context"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
)

// mDNS multicast address and port.
var mdnsAddr = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

// Discoverer implements mDNS-based device discovery by browsing for
// _services._dns-sd._udp.local to find all advertised service types,
// then querying each to discover individual hosts.
type Discoverer struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *Discoverer) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "mdns",
		Priority: 30,
		Requires: []string{"none"},
		Provides: []string{"ip", "hostname"},
	}
}

// listenMulticastUDP is a function variable for testability.
var listenMulticastUDP = func(ifi *net.Interface) (*net.UDPConn, error) {
	return net.ListenMulticastUDP("udp4", ifi, mdnsAddr)
}

// Scan sends mDNS browse queries and collects responses from the local network.
func (d *Discoverer) Scan(ctx context.Context, subnet net.IPNet, results chan<- device.Device) error {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}

	conn, err := listenMulticastUDP(nil)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	// Build a PTR query for _services._dns-sd._udp.local.
	query, err := buildBrowseQuery()
	if err != nil {
		return err
	}

	if _, err := conn.WriteToUDP(query, mdnsAddr); err != nil {
		return err
	}

	// Also query common service types directly for broader discovery.
	for _, svc := range commonServices {
		q, err := buildPTRQuery(svc + ".local.")
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(q, mdnsAddr)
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

		hostnames := parseHostnames(buf[:n])

		results <- device.Device{
			IP:           engine.DupIP(ip),
			Hostnames:    hostnames,
			DiscoveredBy: []string{"mdns"},
		}
	}
}

// commonServices are well-known mDNS service types to query.
var commonServices = []string{
	"_http._tcp",
	"_ssh._tcp",
	"_smb._tcp",
	"_printer._tcp",
	"_ipp._tcp",
	"_airplay._tcp",
	"_raop._tcp",
	"_googlecast._tcp",
	"_homekit._tcp",
	"_companion-link._tcp",
}

// buildBrowseQuery creates a DNS message querying _services._dns-sd._udp.local.
func buildBrowseQuery() ([]byte, error) {
	return buildPTRQuery("_services._dns-sd._udp.local.")
}

// buildPTRQuery creates a DNS PTR query for the given name.
func buildPTRQuery(name string) ([]byte, error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{},
		Questions: []dnsmessage.Question{
			{
				Name:  n,
				Type:  dnsmessage.TypePTR,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	return msg.Pack()
}

// parseHostnames extracts .local hostnames from mDNS response records.
func parseHostnames(data []byte) []string {
	var p dnsmessage.Parser
	if _, err := p.Start(data); err != nil {
		return nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var hostnames []string

	// Answers
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		collectHostname(h.Name.String(), seen, &hostnames)
		if h.Type == dnsmessage.TypePTR {
			r, err := p.PTRResource()
			if err == nil {
				collectHostname(r.PTR.String(), seen, &hostnames)
			}
		} else {
			_ = p.SkipAnswer()
		}
	}

	// Skip authorities.
	_ = p.SkipAllAuthorities()

	// Additionals — often contain A/AAAA records for discovered hosts.
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			break
		}
		collectHostname(h.Name.String(), seen, &hostnames)
		_ = p.SkipAdditional()
	}

	return hostnames
}

func collectHostname(name string, seen map[string]bool, hostnames *[]string) {
	collect(name, extractLocalHostname, seen, hostnames)
	collect(name, extractInstanceName, seen, hostnames)
}

func collect(name string, extract func(string) string, seen map[string]bool, hostnames *[]string) {
	h := extract(name)
	if h != "" && !seen[h] {
		seen[h] = true
		*hostnames = append(*hostnames, h)
	}
}

// extractInstanceName extracts the human-readable instance name from an mDNS
// service PTR target like "John\226s\032iPhone._airplay._tcp.local." →
// "John's iPhone". Returns empty string if the name is not a service instance.
func extractInstanceName(fqdn string) string {
	fqdn = strings.TrimSuffix(fqdn, ".")
	if !strings.HasSuffix(fqdn, ".local") {
		return ""
	}
	// Strip ".local" suffix.
	fqdn = strings.TrimSuffix(fqdn, ".local")

	// Must contain at least instance._service._proto (3 dot-separated segments).
	// Find the first segment starting with "_" — everything before it is the instance name.
	parts := strings.Split(fqdn, ".")
	if len(parts) < 3 {
		return ""
	}
	// Find where the service type starts (first part beginning with "_").
	svcIdx := -1
	for i, p := range parts {
		if strings.HasPrefix(p, "_") {
			svcIdx = i
			break
		}
	}
	if svcIdx <= 0 {
		return "" // no service part found, or instance name is empty
	}
	// Rejoin instance parts (instance name may contain dots, though rare).
	return strings.Join(parts[:svcIdx], ".")
}

// extractLocalHostname extracts a clean hostname from a .local FQDN.
// Returns empty string if not a .local name or if it's a service type.
func extractLocalHostname(fqdn string) string {
	fqdn = strings.TrimSuffix(fqdn, ".")
	if !strings.HasSuffix(fqdn, ".local") {
		return ""
	}
	// Skip service type records like _http._tcp.local
	if strings.HasPrefix(fqdn, "_") {
		return ""
	}
	// Extract the hostname part (e.g., "myhost.local" -> "myhost.local")
	// But skip instance names like "My Printer._ipp._tcp.local"
	parts := strings.Split(fqdn, ".")
	if len(parts) == 2 && parts[1] == "local" {
		return fqdn
	}
	// Could be "hostname._service._tcp.local" — extract hostname
	if len(parts) > 2 && strings.HasPrefix(parts[len(parts)-3], "_") {
		return ""
	}
	return ""
}
