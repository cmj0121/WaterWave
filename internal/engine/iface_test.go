package engine_test

import (
	"testing"

	"github.com/xrspace/waterwave/internal/engine"
)

func TestDetectInterfaceFindsActive(t *testing.T) {
	info, err := engine.DetectInterface("")
	if err != nil {
		t.Skipf("no active interface available: %v", err)
	}

	if info.IP == nil {
		t.Error("IP should not be nil")
	}
	if info.Network.IP == nil {
		t.Error("Network IP should not be nil")
	}
	if info.Network.Mask == nil {
		t.Error("Network Mask should not be nil")
	}
	if info.Interface.Name == "" {
		t.Error("Interface name should not be empty")
	}

	t.Logf("detected: %s (%s) on %s", info.IP, info.Network.String(), info.Interface.Name)
}

func TestDetectInterfaceBadName(t *testing.T) {
	_, err := engine.DetectInterface("nonexistent_iface_xyz")
	if err == nil {
		t.Error("expected error for nonexistent interface")
	}
}
