package engine

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/plugin"
)

// Config holds engine runtime parameters.
type Config struct {
	Subnet net.IPNet
	Logger zerolog.Logger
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

// Run executes all discoverers concurrently, merges results into the store,
// runs detectors on each device, and sends enriched devices to the output channel.
// The output channel is closed when all work is done.
func (e *Engine) Run(ctx context.Context, out chan<- device.Device) error {
	defer close(out)

	log := e.config.Logger

	// Phase 1: Run all discoverers concurrently.
	raw := make(chan device.Device, 64)
	var wg sync.WaitGroup

	for _, disc := range e.registry.Discoverers() {
		meta := disc.Metadata()
		log.Info().Str("plugin", meta.Name).Msg("starting discoverer")

		wg.Add(1)
		go func(d plugin.Discoverer) {
			defer wg.Done()
			if err := d.Scan(ctx, e.config.Subnet, raw); err != nil {
				log.Warn().Err(err).Str("plugin", d.Metadata().Name).Msg("discoverer failed")
			}
		}(disc)
	}

	// Close raw channel when all discoverers finish.
	go func() {
		wg.Wait()
		close(raw)
	}()

	// Phase 2: Merge incoming devices into the store.
	for d := range raw {
		if d.FirstSeen.IsZero() {
			d.FirstSeen = time.Now()
		}
		e.store.Merge(d)
	}

	// Phase 3: Run detector pipeline on each merged device.
	devices := e.store.All()
	detectors := e.registry.Detectors()

	for i := range devices {
		for _, det := range detectors {
			if err := det.Detect(ctx, &devices[i]); err != nil {
				log.Warn().Err(err).
					Str("plugin", det.Metadata().Name).
					Str("ip", devices[i].IP.String()).
					Msg("detector failed")
			}
		}
		out <- devices[i]
	}

	log.Info().Int("count", len(devices)).Msg("scan complete")
	return nil
}
