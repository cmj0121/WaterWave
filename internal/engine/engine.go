package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// Config holds engine runtime parameters.
type Config struct {
	Subnet    net.IPNet
	SelfIP    net.IP           // the local machine's IP (emitted as "self" device)
	SelfMAC   net.HardwareAddr // the local machine's MAC
	GatewayIP net.IP           // detected default gateway IP
	Logger    zerolog.Logger
	Errors    chan<- ScanError      // optional; receives plugin errors during scan
	Events    chan<- PluginEvent    // optional; receives plugin lifecycle events
}

// PluginEvent represents a plugin changing state during scanning.
type PluginEvent struct {
	Plugin string // plugin name
	Phase  string // "start" or "done"
	Kind   string // "discoverer" or "detector"
}

func (e *Engine) sendEvent(ev PluginEvent) {
	if e.config.Events != nil {
		select {
		case e.config.Events <- ev:
		default:
		}
	}
}

// ScanError represents a non-fatal error from a plugin during scanning.
type ScanError struct {
	Plugin  string
	Message string
}

func (e ScanError) Error() string {
	return fmt.Sprintf("%s: %s", e.Plugin, e.Message)
}

// Engine orchestrates discoverers and detectors.
type Engine struct {
	registry *plugin.Registry
	store    *device.Store
	config   Config
}

// New creates a new engine with the given registry and config.
func New(registry *plugin.Registry, config Config) *Engine {
	return &Engine{
		registry: registry,
		store:    device.NewStore(),
		config:   config,
	}
}

// isPermissionError checks if an error is likely a permission/privilege issue.
func isPermissionError(err error) bool {
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "operation not permitted") ||
		strings.Contains(msg, "permission denied") ||
		strings.Contains(msg, "socket: Operation not permitted") ||
		strings.Contains(msg, "You don't have permission")
}

// friendlyError wraps a plugin error with a user-friendly message.
func friendlyError(pluginName string, err error) ScanError {
	if isPermissionError(err) {
		return ScanError{
			Plugin:  pluginName,
			Message: fmt.Sprintf("requires elevated privileges — try: sudo ww   (or run with --disable %s)", pluginName),
		}
	}
	return ScanError{
		Plugin:  pluginName,
		Message: err.Error(),
	}
}

func (e *Engine) sendError(se ScanError) {
	if e.config.Errors != nil {
		select {
		case e.config.Errors <- se:
		default:
		}
	}
}

// Run executes all discoverers concurrently and streams enriched devices
// to the output channel as they arrive. Each new or updated device is
// run through the detector pipeline before being emitted.
// The output channel is closed when all work is done.
func (e *Engine) Run(ctx context.Context, out chan<- device.Device) error {
	defer close(out)

	log := e.config.Logger

	// Emit self-device (the local machine) immediately.
	if e.config.SelfIP != nil {
		self := device.Device{
			IP:           e.config.SelfIP,
			MAC:          e.config.SelfMAC,
			FirstSeen:    time.Now(),
			DiscoveredBy: []string{"self"},
			Extras:       map[string]any{"self": true},
		}
		if hostname, err := os.Hostname(); err == nil && hostname != "" {
			self.Hostnames = []string{hostname}
		}
		e.store.Merge(self)
		out <- self
	}

	// Run all discoverers concurrently, streaming into raw channel.
	raw := make(chan device.Device, 64)
	var wg sync.WaitGroup

	for _, disc := range e.registry.Discoverers() {
		meta := disc.Metadata()
		log.Info().Str("plugin", meta.Name).Msg("starting discoverer")
		e.sendEvent(PluginEvent{Plugin: meta.Name, Phase: "start", Kind: "discoverer"})

		wg.Add(1)
		go func(d plugin.Discoverer) {
			defer wg.Done()
			name := d.Metadata().Name
			defer func() { e.sendEvent(PluginEvent{Plugin: name, Phase: "done", Kind: "discoverer"}) }()
			if err := d.Scan(ctx, e.config.Subnet, raw); err != nil {
				if ctx.Err() != nil {
					return // context cancelled, not a real error
				}
				log.Warn().Err(err).Str("plugin", name).Msg("discoverer failed")
				e.sendError(friendlyError(name, err))
			}
		}(disc)
	}

	go func() {
		wg.Wait()
		close(raw)
	}()

	// Stream: merge each device as it arrives, run detectors on new IPs, emit.
	detectors := e.registry.Detectors()
	count := 0

	for d := range raw {
		if d.FirstSeen.IsZero() {
			d.FirstSeen = time.Now()
		}

		// MergeAndGet returns a safe copy and whether this IP is new.
		merged, isNew := e.store.MergeAndGet(d)

		// Mark gateway device.
		if e.config.GatewayIP != nil && merged.IP.Equal(e.config.GatewayIP) {
			if merged.Extras == nil {
				merged.Extras = make(map[string]any)
			}
			merged.Extras["gateway"] = true
		}

		// Run detectors on first discovery, or when new enrichable data
		// arrived (e.g., MAC from ARP after ICMP found IP first). Detectors
		// already short-circuit via non-overwriting checks, so re-runs are cheap.
		needDetectors := isNew || (len(merged.MAC) >= 3 && merged.Vendor == "")
		if needDetectors {
			e.runDetectors(ctx, detectors, &merged)
		}

		out <- merged
		count++
	}

	log.Info().Int("count", count).Msg("scan complete")
	return nil
}

// RunDetectors executes all registered detectors concurrently on a single device.
// It clears detector-produced fields first so that detectors run fresh.
// This is useful for re-identifying a device on demand.
func (e *Engine) RunDetectors(ctx context.Context, d *device.Device) {
	e.runDetectors(ctx, e.registry.Detectors(), d)
}

// runDetectors executes all detectors concurrently on a single device.
// A mutex protects the device fields since multiple detectors may write.
func (e *Engine) runDetectors(ctx context.Context, detectors []plugin.Detector, merged *device.Device) {
	log := e.config.Logger
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, det := range detectors {
		name := det.Metadata().Name
		e.sendEvent(PluginEvent{Plugin: name, Phase: "start", Kind: "detector"})

		wg.Add(1)
		go func(d plugin.Detector, name string) {
			defer wg.Done()
			defer func() { e.sendEvent(PluginEvent{Plugin: name, Phase: "done", Kind: "detector"}) }()

			mu.Lock()
			devCopy := *merged
			mu.Unlock()

			if err := d.Detect(ctx, &devCopy); err != nil {
				log.Warn().Err(err).
					Str("plugin", name).
					Str("ip", devCopy.IP.String()).
					Msg("detector failed")
				return
			}

			// Merge results back under lock.
			mu.Lock()
			mergeDetectorResult(merged, &devCopy)
			mu.Unlock()
		}(det, name)
	}

	wg.Wait()
}

// mergeDetectorResult copies non-empty fields from src into dst.
func mergeDetectorResult(dst, src *device.Device) {
	if dst.Vendor == "" && src.Vendor != "" {
		dst.Vendor = src.Vendor
	}

	// Merge hostnames.
	seen := make(map[string]bool, len(dst.Hostnames))
	for _, h := range dst.Hostnames {
		seen[h] = true
	}
	for _, h := range src.Hostnames {
		if !seen[h] {
			dst.Hostnames = append(dst.Hostnames, h)
		}
	}

	// Merge extras without overwriting.
	if src.Extras != nil {
		if dst.Extras == nil {
			dst.Extras = make(map[string]any)
		}
		for k, v := range src.Extras {
			if _, exists := dst.Extras[k]; !exists {
				dst.Extras[k] = v
			}
		}
	}
}
