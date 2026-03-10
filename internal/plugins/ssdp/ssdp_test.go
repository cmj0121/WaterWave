package ssdp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Discoverer{}
	meta := d.Metadata()

	if meta.Name != "ssdp" {
		t.Errorf("name = %q, want %q", meta.Name, "ssdp")
	}
	if meta.Priority != 25 {
		t.Errorf("priority = %d, want %d", meta.Priority, 25)
	}
	wantProvides := map[string]bool{"ip": true, "hostname": true}
	for _, p := range meta.Provides {
		delete(wantProvides, p)
	}
	if len(wantProvides) > 0 {
		t.Errorf("missing provides: %v", wantProvides)
	}
}

func TestParseLocation(t *testing.T) {
	tests := []struct {
		location string
		want     string
	}{
		{"http://192.168.1.1:8080/desc.xml", ""},       // IP address, not a hostname
		{"http://myrouter.local:8080/desc.xml", "myrouter.local"}, // hostname
		{"http://printer.home:80/", "printer.home"},
		{"", ""},
		{"://bad-url", ""},
	}

	for _, tt := range tests {
		got := parseLocationHost(tt.location)
		if got != tt.want {
			t.Errorf("parseLocationHost(%q) = %q, want %q", tt.location, got, tt.want)
		}
	}
}

// fakeSSDP builds a minimal SSDP response with the given LOCATION and SERVER headers.
func fakeSSDP(location, server string) []byte {
	resp := "HTTP/1.1 200 OK\r\n"
	if location != "" {
		resp += "LOCATION: " + location + "\r\n"
	}
	if server != "" {
		resp += "SERVER: " + server + "\r\n"
	}
	resp += "ST: ssdp:all\r\n"
	resp += "\r\n"
	return []byte(resp)
}

func TestScanWithMockResponse(t *testing.T) {
	// Create a UDP conn pair: the "remote" will send a fake response back.
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	// Override listenUDP to return a conn bound to a known port,
	// and override ssdpAddr to point to our fake server.
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	clientAddr := clientConn.LocalAddr().(*net.UDPAddr)

	origListenUDP := listenUDP
	listenUDP = func(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
		return clientConn, nil
	}
	defer func() { listenUDP = origListenUDP }()

	origAddr := ssdpAddr
	ssdpAddr = serverAddr
	defer func() { ssdpAddr = origAddr }()

	// Feed a fake SSDP response from the server after receiving the M-SEARCH.
	go func() {
		buf := make([]byte, 4096)
		_, remote, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		resp := fakeSSDP("http://mydevice.local:8080/desc.xml", "Linux/3.0 UPnP/1.0 MyDevice/1.0")
		_, _ = serverConn.WriteToUDP(resp, remote)
	}()

	_, subnet, _ := net.ParseCIDR("127.0.0.0/8")
	results := make(chan device.Device, 10)

	d := &Discoverer{Timeout: 1 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Scan(context.Background(), *subnet, results)
	}()

	if err := <-errCh; err != nil {
		t.Fatalf("Scan error: %v", err)
	}
	close(results)

	var devices []device.Device
	for dev := range results {
		devices = append(devices, dev)
	}

	if len(devices) == 0 {
		t.Fatal("expected at least one device, got none")
	}

	dev := devices[0]
	if dev.IP.String() != "127.0.0.1" {
		t.Errorf("IP = %v, want 127.0.0.1", dev.IP)
	}
	if dev.Extras["ssdp.server"] != "Linux/3.0 UPnP/1.0 MyDevice/1.0" {
		t.Errorf("ssdp.server = %v, want Linux/3.0 UPnP/1.0 MyDevice/1.0", dev.Extras["ssdp.server"])
	}
	if dev.Extras["ssdp.location"] != "http://mydevice.local:8080/desc.xml" {
		t.Errorf("ssdp.location = %v", dev.Extras["ssdp.location"])
	}
	_ = clientAddr // used indirectly via clientConn
}

func TestScanFiltersBySubnet(t *testing.T) {
	// Set up a server on 127.0.0.1 but scan a different subnet.
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}

	origListenUDP := listenUDP
	listenUDP = func(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
		return clientConn, nil
	}
	defer func() { listenUDP = origListenUDP }()

	origAddr := ssdpAddr
	ssdpAddr = serverAddr
	defer func() { ssdpAddr = origAddr }()

	go func() {
		buf := make([]byte, 4096)
		_, remote, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		resp := fakeSSDP("http://192.168.1.1:8080/desc.xml", "Router/1.0")
		_, _ = serverConn.WriteToUDP(resp, remote)
	}()

	// Subnet 10.0.0.0/24 does NOT include 127.0.0.1.
	_, subnet, _ := net.ParseCIDR("10.0.0.0/24")
	results := make(chan device.Device, 10)

	d := &Discoverer{Timeout: 500 * time.Millisecond}
	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Scan(context.Background(), *subnet, results)
	}()

	if err := <-errCh; err != nil {
		t.Fatalf("Scan error: %v", err)
	}
	close(results)

	var devices []device.Device
	for dev := range results {
		devices = append(devices, dev)
	}

	if len(devices) != 0 {
		t.Errorf("expected no devices for out-of-subnet response, got %d", len(devices))
	}
}

func TestScanDeduplicates(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = serverConn.Close() }()
	serverAddr := serverConn.LocalAddr().(*net.UDPAddr)

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}

	origListenUDP := listenUDP
	listenUDP = func(network string, laddr *net.UDPAddr) (*net.UDPConn, error) {
		return clientConn, nil
	}
	defer func() { listenUDP = origListenUDP }()

	origAddr := ssdpAddr
	ssdpAddr = serverAddr
	defer func() { ssdpAddr = origAddr }()

	// Send two responses from the same IP.
	go func() {
		buf := make([]byte, 4096)
		_, remote, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		resp1 := fakeSSDP("http://192.168.1.1:8080/desc.xml", "Device/1.0")
		resp2 := fakeSSDP("http://192.168.1.1:8080/other.xml", "Device/2.0")
		_, _ = serverConn.WriteToUDP(resp1, remote)
		_, _ = serverConn.WriteToUDP(resp2, remote)
	}()

	_, subnet, _ := net.ParseCIDR("127.0.0.0/8")
	results := make(chan device.Device, 10)

	d := &Discoverer{Timeout: 1 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Scan(context.Background(), *subnet, results)
	}()

	if err := <-errCh; err != nil {
		t.Fatalf("Scan error: %v", err)
	}
	close(results)

	var devices []device.Device
	for dev := range results {
		devices = append(devices, dev)
	}

	if len(devices) != 1 {
		t.Errorf("expected 1 device (deduplicated), got %d", len(devices))
	}
}
