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
		Provides: []string{"services", "hostname"},
	}
}

// queryServicesWithName is a function variable for testability.
var queryServicesWithName = func(ctx context.Context, ip net.IP, timeout time.Duration) serviceResult {
	return probeServicesWithName(ctx, ip, timeout)
}

// serviceResult holds both the service types and any instance name discovered.
type serviceResult struct {
	services []string
	name     string // human-readable instance name (e.g. "John's iPhone")
}

// Detect queries the device for known mDNS service types and stores results
// in Extras["mdns.services"] and Extras["mdns.name"].
func (d *ServiceDetector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}

	result := queryServicesWithName(ctx, dev.IP, timeout)
	if len(result.services) == 0 {
		return nil
	}

	if !dev.HasExtra("mdns.services") {
		dev.SetExtra("mdns.services", strings.Join(result.services, ", "))
	}
	if result.name != "" && !dev.HasExtra("mdns.name") {
		dev.SetExtra("mdns.name", result.name)
		dev.AddHostname(result.name)
	}
	return nil
}

// probeServicesWithName sends unicast mDNS queries for each common service type
// to a specific host and returns which services responded plus any instance name.
func probeServicesWithName(ctx context.Context, ip net.IP, timeout time.Duration) serviceResult {
	addr := &net.UDPAddr{IP: ip, Port: 5353}

	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return serviceResult{}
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
	var instanceName string
	buf := make([]byte, 4096)

	for ctx.Err() == nil {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}

		services, names := parseServiceTypesAndNames(buf[:n])
		for _, svc := range services {
			found[svc] = true
		}
		// Use the first instance name found.
		if instanceName == "" && len(names) > 0 {
			instanceName = names[0]
		}
	}

	result := make([]string, 0, len(found))
	for svc := range found {
		result = append(result, svc)
	}
	sort.Strings(result)
	return serviceResult{services: result, name: instanceName}
}

// parseServiceTypesAndNames extracts both service types and instance names
// from mDNS response PTR records.
func parseServiceTypesAndNames(data []byte) ([]string, []string) {
	var p dnsmessage.Parser
	if _, err := p.Start(data); err != nil {
		return nil, nil
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, nil
	}

	seenSvc := make(map[string]bool)
	seenName := make(map[string]bool)
	var services []string
	var names []string

	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if h.Type == dnsmessage.TypePTR {
			svc := extractServiceType(h.Name.String())
			if svc != "" && !seenSvc[svc] {
				seenSvc[svc] = true
				services = append(services, svc)
			}
			r, err := p.PTRResource()
			if err != nil {
				break
			}
			inst := extractInstanceName(r.PTR.String())
			if inst != "" && !seenName[inst] {
				seenName[inst] = true
				names = append(names, inst)
			}
		} else {
			if err := p.SkipAnswer(); err != nil {
				break
			}
		}
	}

	return services, names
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
