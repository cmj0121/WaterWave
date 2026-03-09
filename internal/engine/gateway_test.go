package engine

import (
	"runtime"
	"testing"
)

func TestDetectGateway(t *testing.T) {
	gw, err := DetectGateway()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		if err == nil {
			t.Fatal("expected error on unsupported OS")
		}
		return
	}

	if err != nil {
		t.Skipf("could not detect gateway (might be in CI): %v", err)
	}

	if gw == nil {
		t.Fatal("gateway IP is nil")
	}

	if gw.To4() == nil {
		t.Errorf("expected IPv4 gateway, got %v", gw)
	}

	t.Logf("detected gateway: %s", gw)
}
