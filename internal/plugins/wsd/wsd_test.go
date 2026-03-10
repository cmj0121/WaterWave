package wsd

import (
	"context"
	"encoding/xml"
	"net"
	"testing"
	"time"

	"github.com/xrspace/waterwave/internal/device"
)

func TestMetadata(t *testing.T) {
	d := &Discoverer{}
	meta := d.Metadata()

	if meta.Name != "wsd" {
		t.Errorf("name = %q, want %q", meta.Name, "wsd")
	}
	if meta.Priority != 26 {
		t.Errorf("priority = %d, want %d", meta.Priority, 26)
	}
	wantProvides := map[string]bool{"ip": true, "hostname": true}
	for _, p := range meta.Provides {
		delete(wantProvides, p)
	}
	if len(wantProvides) > 0 {
		t.Errorf("missing provides: %v", wantProvides)
	}
	wantRequires := map[string]bool{"none": true}
	for _, r := range meta.Requires {
		delete(wantRequires, r)
	}
	if len(wantRequires) > 0 {
		t.Errorf("missing requires: %v", wantRequires)
	}
}

// fakeProbeMatchResponse builds a WS-Discovery ProbeMatch XML response.
func fakeProbeMatchResponse(xaddrs, types string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
               xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <soap:Header>
    <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
  </soap:Header>
  <soap:Body>
    <wsd:ProbeMatches>
      <wsd:ProbeMatch>
        <wsd:Types>` + types + `</wsd:Types>
        <wsd:XAddrs>` + xaddrs + `</wsd:XAddrs>
      </wsd:ProbeMatch>
    </wsd:ProbeMatches>
  </soap:Body>
</soap:Envelope>`)
}

func TestParseProbeMatch(t *testing.T) {
	data := fakeProbeMatchResponse(
		"http://192.168.1.5:5357/wsd",
		"wsdp:Device pub:Computer",
	)

	matches := parseProbeMatch(data)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}

	m := matches[0]
	if m.XAddrs != "http://192.168.1.5:5357/wsd" {
		t.Errorf("XAddrs = %q, want %q", m.XAddrs, "http://192.168.1.5:5357/wsd")
	}
	if m.Types != "wsdp:Device pub:Computer" {
		t.Errorf("Types = %q, want %q", m.Types, "wsdp:Device pub:Computer")
	}
}

func TestParseProbeMatchMultiple(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
               xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <soap:Body>
    <wsd:ProbeMatches>
      <wsd:ProbeMatch>
        <wsd:Types>wsdp:Device</wsd:Types>
        <wsd:XAddrs>http://192.168.1.5:5357/wsd</wsd:XAddrs>
      </wsd:ProbeMatch>
      <wsd:ProbeMatch>
        <wsd:Types>wsdp:Printer</wsd:Types>
        <wsd:XAddrs>http://192.168.1.10:80/wsd</wsd:XAddrs>
      </wsd:ProbeMatch>
    </wsd:ProbeMatches>
  </soap:Body>
</soap:Envelope>`)

	matches := parseProbeMatch(data)
	if len(matches) != 2 {
		t.Fatalf("expected 2 matches, got %d", len(matches))
	}
	if matches[0].XAddrs != "http://192.168.1.5:5357/wsd" {
		t.Errorf("match[0].XAddrs = %q", matches[0].XAddrs)
	}
	if matches[1].Types != "wsdp:Printer" {
		t.Errorf("match[1].Types = %q", matches[1].Types)
	}
}

func TestParseProbeMatchInvalid(t *testing.T) {
	matches := parseProbeMatch([]byte("not xml at all"))
	if len(matches) != 0 {
		t.Errorf("expected 0 matches for invalid XML, got %d", len(matches))
	}
}

func TestParseProbeMatchNamespaceAware(t *testing.T) {
	// Verify the struct tags work with proper namespace-aware XML parsing.
	var env probeMatchEnvelope
	data := fakeProbeMatchResponse("http://10.0.0.1:5357/wsd", "wsdp:Device")
	if err := xml.Unmarshal(data, &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(env.Body.ProbeMatches.Matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(env.Body.ProbeMatches.Matches))
	}
}

func TestExtractIPAndHost(t *testing.T) {
	tests := []struct {
		xaddr    string
		wantIP   string
		wantHost string
	}{
		{"http://192.168.1.5:5357/wsd", "192.168.1.5", ""},
		{"http://10.0.0.1:80/", "10.0.0.1", ""},
		{"://bad-url", "", ""},
		{"", "", ""},
	}

	for _, tt := range tests {
		ip, host := extractIPAndHost(context.Background(), tt.xaddr)
		gotIP := ""
		if ip != nil {
			gotIP = ip.String()
		}
		if gotIP != tt.wantIP {
			t.Errorf("extractIPAndHost(%q) ip = %q, want %q", tt.xaddr, gotIP, tt.wantIP)
		}
		if host != tt.wantHost {
			t.Errorf("extractIPAndHost(%q) host = %q, want %q", tt.xaddr, host, tt.wantHost)
		}
	}
}

func TestScanWithMockResponse(t *testing.T) {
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

	origAddr := wsdAddr
	wsdAddr = serverAddr
	defer func() { wsdAddr = origAddr }()

	go func() {
		buf := make([]byte, 65535)
		_, remote, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		resp := fakeProbeMatchResponse("http://127.0.0.1:5357/wsd", "wsdp:Device pub:Computer")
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
	if dev.Extras["wsd.types"] != "wsdp:Device pub:Computer" {
		t.Errorf("wsd.types = %v, want %q", dev.Extras["wsd.types"], "wsdp:Device pub:Computer")
	}
	if len(dev.DiscoveredBy) == 0 || dev.DiscoveredBy[0] != "wsd" {
		t.Errorf("DiscoveredBy = %v, want [wsd]", dev.DiscoveredBy)
	}
}

func TestScanFiltersBySubnet(t *testing.T) {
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

	origAddr := wsdAddr
	wsdAddr = serverAddr
	defer func() { wsdAddr = origAddr }()

	go func() {
		buf := make([]byte, 65535)
		_, remote, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// Response contains IP 192.168.1.5 which is outside 10.0.0.0/24.
		resp := fakeProbeMatchResponse("http://192.168.1.5:5357/wsd", "wsdp:Device")
		_, _ = serverConn.WriteToUDP(resp, remote)
	}()

	// The XAddrs IP is 192.168.1.5 but we filter by subnet 10.0.0.0/24.
	// Note: the UDP source will be 127.0.0.1 but the IP is extracted from XAddrs.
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
		t.Errorf("expected no devices for out-of-subnet XAddrs, got %d", len(devices))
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

	origAddr := wsdAddr
	wsdAddr = serverAddr
	defer func() { wsdAddr = origAddr }()

	// Send two responses with the same XAddrs IP.
	go func() {
		buf := make([]byte, 65535)
		_, remote, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		resp1 := fakeProbeMatchResponse("http://127.0.0.1:5357/wsd", "wsdp:Device")
		resp2 := fakeProbeMatchResponse("http://127.0.0.1:5357/wsd", "wsdp:Printer")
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

func TestScanNoResponses(t *testing.T) {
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

	origAddr := wsdAddr
	wsdAddr = serverAddr
	defer func() { wsdAddr = origAddr }()

	// No responses — just let the read timeout.
	// Consume the probe so server doesn't block.
	go func() {
		buf := make([]byte, 65535)
		_, _, _ = serverConn.ReadFromUDP(buf)
	}()

	_, subnet, _ := net.ParseCIDR("192.168.1.0/24")
	results := make(chan device.Device, 10)

	d := &Discoverer{Timeout: 300 * time.Millisecond}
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
		t.Errorf("expected no devices, got %d", len(devices))
	}
}
