package mdns

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// ServiceDetector queries individual devices for advertised mDNS services.
type ServiceDetector struct {
	Timeout time.Duration
}

// Metadata returns the plugin metadata.
func (d *ServiceDetector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "mdns-services",
		Priority: 30,
		Requires: []string{"ip"},
		Provides: []string{"services"},
	}
}

// queryServices is a function variable for testability.
var queryServices = func(ctx context.Context, ip net.IP, timeout time.Duration) []string {
	return probeServices(ctx, ip, timeout)
}

// Detect queries the device for known mDNS service types and stores results
// in Extras["mdns.services"].
func (d *ServiceDetector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	services := queryServices(ctx, dev.IP, timeout)
	if len(services) == 0 {
		return nil
	}

	if dev.Extras == nil {
		dev.Extras = make(map[string]any)
	}
	// Don't overwrite existing service data.
	if _, ok := dev.Extras["mdns.services"]; !ok {
		dev.Extras["mdns.services"] = strings.Join(services, ", ")
	}
	return nil
}

// probeServices sends unicast mDNS queries for each common service type
// to a specific host and returns which services responded.
func probeServices(ctx context.Context, ip net.IP, timeout time.Duration) []string {
	addr := &net.UDPAddr{IP: ip, Port: 5353}

	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Send queries for all common service types.
	for _, svc := range commonServices {
		q, err := buildPTRQuery(svc + ".local.")
		if err != nil {
			continue
		}
		if _, err := conn.Write(q); err != nil {
			continue
		}
	}

	// Collect responses.
	found := make(map[string]bool)
	buf := make([]byte, 4096)

	for ctx.Err() == nil {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}

		services := parseServiceTypes(buf[:n])
		for _, svc := range services {
			found[svc] = true
		}
	}

	result := make([]string, 0, len(found))
	for svc := range found {
		result = append(result, svc)
	}
	sort.Strings(result)
	return result
}

// parseServiceTypes extracts service type names from mDNS response PTR records.
func parseServiceTypes(data []byte) []string {
	var p dnsmessage.Parser
	if _, err := p.Start(data); err != nil {
		return nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil
	}

	seen := make(map[string]bool)
	var services []string

	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if h.Type == dnsmessage.TypePTR {
			// The header name is the service type (e.g., _http._tcp.local.)
			svc := extractServiceType(h.Name.String())
			if svc != "" && !seen[svc] {
				seen[svc] = true
				services = append(services, svc)
			}
			if _, err := p.PTRResource(); err != nil {
				break
			}
		} else {
			if err := p.SkipAnswer(); err != nil {
				break
			}
		}
	}

	return services
}

// extractServiceType extracts a clean service type from a DNS name.
// e.g., "_http._tcp.local." -> "_http._tcp"
func extractServiceType(name string) string {
	name = strings.TrimSuffix(name, ".")
	name = strings.TrimSuffix(name, ".local")
	if !strings.HasPrefix(name, "_") {
		return ""
	}
	// Should be "_service._proto" format.
	parts := strings.SplitN(name, ".", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[1], "_") {
		return ""
	}
	return parts[0] + "." + parts[1]
}
