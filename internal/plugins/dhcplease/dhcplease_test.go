package dhcplease

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Discoverer{}
	m := d.Metadata()
	if m.Name != "dhcp-lease" {
		t.Errorf("name = %q, want dhcp-lease", m.Name)
	}
	if m.Priority != 40 {
		t.Errorf("priority = %d, want 40", m.Priority)
	}
}

func TestParseISCLeases(t *testing.T) {
	data := `
lease 192.168.1.10 {
  starts 4 2024/01/01 00:00:00;
  ends 4 2024/01/02 00:00:00;
  hardware ethernet aa:bb:cc:dd:ee:01;
  client-hostname "laptop";
}
lease 192.168.1.20 {
  starts 4 2024/01/01 00:00:00;
  ends 4 2024/01/02 00:00:00;
  hardware ethernet aa:bb:cc:dd:ee:02;
  client-hostname "printer";
}
`
	leases := parseLeases(data)
	if len(leases) != 2 {
		t.Fatalf("expected 2 leases, got %d", len(leases))
	}

	if leases[0].ip != "192.168.1.10" {
		t.Errorf("lease[0].ip = %q", leases[0].ip)
	}
	if leases[0].mac != "aa:bb:cc:dd:ee:01" {
		t.Errorf("lease[0].mac = %q", leases[0].mac)
	}
	if leases[0].hostname != "laptop" {
		t.Errorf("lease[0].hostname = %q", leases[0].hostname)
	}

	if leases[1].ip != "192.168.1.20" {
		t.Errorf("lease[1].ip = %q", leases[1].ip)
	}
	if leases[1].hostname != "printer" {
		t.Errorf("lease[1].hostname = %q", leases[1].hostname)
	}
}

func TestParseMacOSLeases(t *testing.T) {
	data := `{
	ip_address=192.168.1.10
	hw_address=1,aa:bb:cc:dd:ee:01
	name=macbook
	lease=0x12345678
}
{
	ip_address=192.168.1.20
	hw_address=1,aa:bb:cc:dd:ee:02
	name=iphone
	lease=0x12345679
}
`
	leases := parseLeases(data)
	if len(leases) != 2 {
		t.Fatalf("expected 2 leases, got %d", len(leases))
	}

	if leases[0].ip != "192.168.1.10" {
		t.Errorf("lease[0].ip = %q", leases[0].ip)
	}
	if leases[0].mac != "aa:bb:cc:dd:ee:01" {
		t.Errorf("lease[0].mac = %q", leases[0].mac)
	}
	if leases[0].hostname != "macbook" {
		t.Errorf("lease[0].hostname = %q", leases[0].hostname)
	}

	if leases[1].ip != "192.168.1.20" {
		t.Errorf("lease[1].ip = %q", leases[1].ip)
	}
	if leases[1].hostname != "iphone" {
		t.Errorf("lease[1].hostname = %q", leases[1].hostname)
	}
}

func TestParseDeduplicates(t *testing.T) {
	data := `
lease 192.168.1.10 {
  hardware ethernet aa:bb:cc:dd:ee:01;
  client-hostname "first";
}
lease 192.168.1.10 {
  hardware ethernet aa:bb:cc:dd:ee:01;
  client-hostname "second";
}
`
	leases := parseLeases(data)
	if len(leases) != 1 {
		t.Fatalf("expected 1 deduplicated lease, got %d", len(leases))
	}
	if leases[0].hostname != "second" {
		t.Errorf("should keep newest (last) occurrence, got hostname=%q", leases[0].hostname)
	}
}

func TestScanWithMockFile(t *testing.T) {
	// Mock readFile to return ISC-style leases.
	origReadFile := readFile
	defer func() { readFile = origReadFile }()

	readFile = func(path string) ([]byte, error) {
		return []byte(`
lease 192.168.1.10 {
  hardware ethernet aa:bb:cc:dd:ee:01;
  client-hostname "test-host";
}
lease 10.0.0.5 {
  hardware ethernet aa:bb:cc:dd:ee:02;
  client-hostname "outside";
}
`), nil
	}

	_, subnet, _ := net.ParseCIDR("192.168.1.0/24")
	results := make(chan device.Device, 10)
	d := &Discoverer{}
	if err := d.Scan(context.Background(), *subnet, results); err != nil {
		t.Fatal(err)
	}
	close(results)

	var devices []device.Device
	for dev := range results {
		devices = append(devices, dev)
	}

	if len(devices) != 1 {
		t.Fatalf("expected 1 device in subnet, got %d", len(devices))
	}
	if devices[0].IP.String() != "192.168.1.10" {
		t.Errorf("ip = %s, want 192.168.1.10", devices[0].IP)
	}
	if devices[0].MAC.String() != "aa:bb:cc:dd:ee:01" {
		t.Errorf("mac = %s", devices[0].MAC)
	}
	if len(devices[0].Hostnames) == 0 || devices[0].Hostnames[0] != "test-host" {
		t.Errorf("hostnames = %v", devices[0].Hostnames)
	}
	if devices[0].DiscoveredBy[0] != "dhcp-lease" {
		t.Errorf("discoveredBy = %v", devices[0].DiscoveredBy)
	}
}

func TestScanMissingFileNotError(t *testing.T) {
	origReadFile := readFile
	defer func() { readFile = origReadFile }()

	readFile = func(path string) ([]byte, error) {
		return nil, fmt.Errorf("open %s: %w", path, os.ErrNotExist)
	}

	_, subnet, _ := net.ParseCIDR("192.168.1.0/24")
	results := make(chan device.Device, 10)
	d := &Discoverer{}
	if err := d.Scan(context.Background(), *subnet, results); err != nil {
		t.Fatalf("missing lease file should not be an error, got: %v", err)
	}
	close(results)
}

func TestScanEmptyFile(t *testing.T) {
	origReadFile := readFile
	defer func() { readFile = origReadFile }()

	readFile = func(path string) ([]byte, error) {
		return []byte(""), nil
	}

	_, subnet, _ := net.ParseCIDR("192.168.1.0/24")
	results := make(chan device.Device, 10)
	d := &Discoverer{}
	if err := d.Scan(context.Background(), *subnet, results); err != nil {
		t.Fatal(err)
	}
	close(results)

	var count int
	for range results {
		count++
	}
	if count != 0 {
		t.Errorf("expected 0 devices from empty file, got %d", count)
	}
}

func TestParseMacOSStripHWType(t *testing.T) {
	data := `{
	ip_address=192.168.1.5
	hw_address=1,de:ad:be:ef:ca:fe
	name=test
}
`
	leases := parseMacOSLeases(data)
	if len(leases) != 1 {
		t.Fatalf("expected 1 lease, got %d", len(leases))
	}
	if leases[0].mac != "de:ad:be:ef:ca:fe" {
		t.Errorf("mac should strip type prefix, got %q", leases[0].mac)
	}
}
