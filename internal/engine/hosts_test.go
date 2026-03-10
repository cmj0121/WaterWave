package engine_test

import (
	"net"
	"testing"

	"github.com/xrspace/waterwave/internal/engine"
)

func TestHostsInSubnet24(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("192.168.1.0/24")
	hosts := engine.HostsInSubnet(*subnet)

	if len(hosts) != 254 {
		t.Fatalf("expected 254 hosts for /24, got %d", len(hosts))
	}
	if hosts[0].String() != "192.168.1.1" {
		t.Errorf("first host = %s, want 192.168.1.1", hosts[0])
	}
	if hosts[253].String() != "192.168.1.254" {
		t.Errorf("last host = %s, want 192.168.1.254", hosts[253])
	}
}

func TestHostsInSubnet30(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.0/30")
	hosts := engine.HostsInSubnet(*subnet)

	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts for /30, got %d", len(hosts))
	}
	if hosts[0].String() != "10.0.0.1" {
		t.Errorf("first host = %s, want 10.0.0.1", hosts[0])
	}
	if hosts[1].String() != "10.0.0.2" {
		t.Errorf("second host = %s, want 10.0.0.2", hosts[1])
	}
}

func TestHostsInSubnet32(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.5/32")
	hosts := engine.HostsInSubnet(*subnet)

	if len(hosts) != 1 {
		t.Fatalf("expected 1 host for /32, got %d", len(hosts))
	}
	if hosts[0].String() != "10.0.0.5" {
		t.Errorf("host = %s, want 10.0.0.5", hosts[0])
	}
}

func TestHostsInSubnet31(t *testing.T) {
	_, subnet, _ := net.ParseCIDR("10.0.0.4/31")
	hosts := engine.HostsInSubnet(*subnet)

	// /31 point-to-point: both addresses usable.
	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts for /31, got %d", len(hosts))
	}
}
