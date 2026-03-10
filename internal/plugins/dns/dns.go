package dns

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// DefaultTimeout is the default timeout for reverse DNS lookups.
const DefaultTimeout = 2 * time.Second

// Detector performs reverse DNS lookups to resolve hostnames for devices.
type Detector struct {
	Timeout time.Duration
}

// New returns a Detector with the default timeout.
func New() *Detector {
	return &Detector{Timeout: DefaultTimeout}
}

// Metadata returns the plugin metadata.
func (d *Detector) Metadata() plugin.Meta {
	return plugin.Meta{
		Name:     "dns",
		Priority: 20,
		Requires: []string{"none"},
		Provides: []string{"hostname"},
	}
}

// Detect performs a reverse DNS lookup on the device's IP and appends any
// discovered hostnames (deduplicated) to the device.
func (d *Detector) Detect(ctx context.Context, dev *device.Device) error {
	if dev.IP == nil {
		return nil
	}

	timeout := d.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}

	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	names, err := lookupAddr(lookupCtx, dev.IP.String())
	if err != nil || len(names) == 0 {
		return nil
	}

	existing := make(map[string]struct{}, len(dev.Hostnames))
	for _, h := range dev.Hostnames {
		existing[h] = struct{}{}
	}

	for _, name := range names {
		name = strings.TrimRight(name, ".")
		if name == "" {
			continue
		}
		if _, ok := existing[name]; ok {
			continue
		}
		dev.Hostnames = append(dev.Hostnames, name)
		existing[name] = struct{}{}
	}

	return nil
}

// lookupAddr wraps net.Resolver so it can be replaced in tests.
var lookupAddr = defaultLookupAddr

func defaultLookupAddr(ctx context.Context, addr string) ([]string, error) {
	r := &net.Resolver{}
	return r.LookupAddr(ctx, addr)
}
