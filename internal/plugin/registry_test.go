package plugin_test

import (
	"context"
	"net"
	"testing"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/plugin"
)

// stubDiscoverer implements Discoverer for testing.
type stubDiscoverer struct {
	meta plugin.Meta
}

func (s stubDiscoverer) Metadata() plugin.Meta { return s.meta }
func (s stubDiscoverer) Scan(_ context.Context, _ net.IPNet, _ chan<- device.Device) error {
	return nil
}

// stubDetector implements Detector for testing.
type stubDetector struct {
	meta plugin.Meta
}

func (s stubDetector) Metadata() plugin.Meta                          { return s.meta }
func (s stubDetector) Detect(_ context.Context, _ *device.Device) error { return nil }

func TestRegistryDiscoverersSortedByPriority(t *testing.T) {
	r := plugin.NewRegistry()
	r.RegisterDiscoverer(stubDiscoverer{meta: plugin.Meta{Name: "slow", Priority: 30}})
	r.RegisterDiscoverer(stubDiscoverer{meta: plugin.Meta{Name: "fast", Priority: 10}})
	r.RegisterDiscoverer(stubDiscoverer{meta: plugin.Meta{Name: "mid", Priority: 20}})

	ds := r.Discoverers()
	if len(ds) != 3 {
		t.Fatalf("expected 3 discoverers, got %d", len(ds))
	}

	want := []string{"fast", "mid", "slow"}
	for i, d := range ds {
		if d.Metadata().Name != want[i] {
			t.Errorf("discoverers[%d] = %q, want %q", i, d.Metadata().Name, want[i])
		}
	}
}

func TestRegistryDetectorsSortedByPriority(t *testing.T) {
	r := plugin.NewRegistry()
	r.RegisterDetector(stubDetector{meta: plugin.Meta{Name: "last", Priority: 20}})
	r.RegisterDetector(stubDetector{meta: plugin.Meta{Name: "first", Priority: 10}})

	ds := r.Detectors()
	if len(ds) != 2 {
		t.Fatalf("expected 2 detectors, got %d", len(ds))
	}
	if ds[0].Metadata().Name != "first" {
		t.Errorf("detectors[0] = %q, want %q", ds[0].Metadata().Name, "first")
	}
	if ds[1].Metadata().Name != "last" {
		t.Errorf("detectors[1] = %q, want %q", ds[1].Metadata().Name, "last")
	}
}

func TestRegistryEmpty(t *testing.T) {
	r := plugin.NewRegistry()
	if len(r.Discoverers()) != 0 {
		t.Error("expected empty discoverers")
	}
	if len(r.Detectors()) != 0 {
		t.Error("expected empty detectors")
	}
}
