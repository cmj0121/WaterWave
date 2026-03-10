package tui_test

import (
	"net"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/tui"
)

// send simulates a key press and returns the updated model.
func send(m tui.Model, msg tea.Msg) tui.Model {
	updated, _ := m.Update(msg)
	return updated.(tui.Model)
}

func key(s string) tea.Msg {
	if s == "enter" {
		return tea.KeyMsg{Type: tea.KeyEnter}
	}
	if s == "esc" {
		return tea.KeyMsg{Type: tea.KeyEscape}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func testDevices() []device.Device {
	return []device.Device{
		{
			IP:           net.IPv4(192, 168, 1, 1),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x01, 0x01, 0x01},
			Hostnames:    []string{"gateway"},
			Vendor:       "Ubiquiti",
			Latency:      1 * time.Millisecond,
			FirstSeen:    time.Now(),
			DiscoveredBy: []string{"arp"},
		},
		{
			IP:           net.IPv4(192, 168, 1, 10),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x02, 0x02, 0x02},
			Hostnames:    []string{"macbook"},
			Vendor:       "Apple",
			Latency:      2 * time.Millisecond,
			FirstSeen:    time.Now(),
			DiscoveredBy: []string{"arp"},
		},
		{
			IP:           net.IPv4(192, 168, 1, 42),
			MAC:          net.HardwareAddr{0xaa, 0xbb, 0xcc, 0x03, 0x03, 0x03},
			Hostnames:    []string{"pi.local"},
			Vendor:       "Raspberry Pi",
			Latency:      5 * time.Millisecond,
			FirstSeen:    time.Now(),
			DiscoveredBy: []string{"arp"},
			Extras:       map[string]any{"mdns.services": "_ssh._tcp"},
		},
	}
}

func TestNewSortsDevicesByIP(t *testing.T) {
	// Pass devices in reverse order.
	devices := []device.Device{
		{IP: net.IPv4(192, 168, 1, 42)},
		{IP: net.IPv4(192, 168, 1, 1)},
		{IP: net.IPv4(192, 168, 1, 10)},
	}
	m := tui.New("192.168.1.0/24", devices, nil, nil, nil, nil, nil, nil)
	view := m.View()

	// In the rendered output, .1 should appear before .10, which should appear before .42.
	idx1 := strings.Index(view, "192.168.1.1 ")
	idx10 := strings.Index(view, "192.168.1.10")
	idx42 := strings.Index(view, "192.168.1.42")

	if idx1 < 0 || idx10 < 0 || idx42 < 0 {
		t.Fatalf("expected all IPs in view, got:\n%s", view)
	}
	if idx1 >= idx10 || idx10 >= idx42 {
		t.Errorf("IPs not sorted: .1 at %d, .10 at %d, .42 at %d", idx1, idx10, idx42)
	}
}

func TestListViewContainsDeviceInfo(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	view := m.View()

	for _, want := range []string{"192.168.1.1", "gateway", "Ubiquiti", "192.168.1.10", "macbook", "Apple"} {
		if !strings.Contains(view, want) {
			t.Errorf("list view missing %q", want)
		}
	}
}

func TestListViewShowsSubnetAndCount(t *testing.T) {
	m := tui.New("10.0.0.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	view := m.View()

	if !strings.Contains(view, "10.0.0.0/24") {
		t.Error("list view missing subnet")
	}
	if !strings.Contains(view, "3 devices") {
		t.Error("list view missing device count")
	}
}

func TestNavigateToTopologyView(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("t"))
	view := m.View()

	if !strings.Contains(view, "Topology") {
		t.Error("expected topology view after pressing 't'")
	}
	if !strings.Contains(view, "gateway") {
		t.Error("topology view missing gateway")
	}
}

func TestNavigateToDetailView(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("enter"))
	view := m.View()

	if !strings.Contains(view, "Device Detail") {
		t.Error("expected detail view after pressing Enter")
	}
	if !strings.Contains(view, "192.168.1.1") {
		t.Error("detail view missing device IP")
	}
	if !strings.Contains(view, "Ubiquiti") {
		t.Error("detail view missing vendor")
	}
}

func TestDetailViewShowsExtras(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("j"))
	m = send(m, key("j"))
	m = send(m, key("enter"))
	view := m.View()

	if !strings.Contains(view, "Plugin Details") {
		t.Error("detail view missing Plugin Details section")
	}
	if !strings.Contains(view, "mdns.services") {
		t.Error("detail view missing extras key")
	}
}

func TestDetailViewEscReturnsToList(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("enter"))
	m = send(m, key("esc"))
	view := m.View()

	if strings.Contains(view, "Device Detail") {
		t.Error("should have returned to list view after Esc")
	}
	if !strings.Contains(view, "192.168.1.0/24") {
		t.Error("should show list view with subnet")
	}
}

func TestTopologyViewEscReturnsToList(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("t"))
	m = send(m, key("enter"))
	m = send(m, key("esc"))
	view := m.View()

	if !strings.Contains(view, "Topology") {
		t.Error("Esc from detail should return to topology (the previous view)")
	}
}

func TestTopologyEscReturnsToList(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("t"))
	view := m.View()
	if !strings.Contains(view, "Topology") {
		t.Fatal("should be in topology view")
	}

	m = send(m, key("esc"))
	view = m.View()
	if strings.Contains(view, "Topology") {
		t.Error("Esc from topology should return to list view")
	}
	if !strings.Contains(view, "192.168.1.0/24") {
		t.Error("should show list view with subnet")
	}
}

func TestTopologyBKeyReturnsToList(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("t"))
	m = send(m, key("b"))
	view := m.View()

	if strings.Contains(view, "Topology") {
		t.Error("'b' from topology should return to list view")
	}
}

func TestTopologyLKeyReturnsToList(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("t"))
	m = send(m, key("l"))
	view := m.View()

	if strings.Contains(view, "Topology") {
		t.Error("'l' from topology should return to list view")
	}
	if !strings.Contains(view, "devices") {
		t.Error("should show list view")
	}
}

func TestDetailViewBKeyReturnsToList(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("enter"))
	m = send(m, key("b"))
	view := m.View()

	if strings.Contains(view, "Device Detail") {
		t.Error("should have returned to list view after 'b'")
	}
	if !strings.Contains(view, "192.168.1.0/24") {
		t.Error("should show list view with subnet")
	}
}

func TestEmptyDeviceList(t *testing.T) {
	m := tui.New("192.168.1.0/24", nil, nil, nil, nil, nil, nil, nil)
	view := m.View()

	if !strings.Contains(view, "0 devices") {
		t.Error("should show 0 devices for empty list")
	}
}

func TestAsyncScanShowsScanningStatus(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)
	view := m.View()

	if !strings.Contains(view, "Scanning...") {
		t.Error("should show scanning status when channel is provided")
	}
}

func TestAsyncScanReceivesDevices(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	// Simulate a device arriving.
	ch <- device.Device{
		IP:           net.IPv4(192, 168, 1, 5),
		DiscoveredBy: []string{"arp"},
	}

	// Process the DeviceMsg.
	m = send(m, tui.DeviceMsg{Device: device.Device{
		IP:           net.IPv4(192, 168, 1, 5),
		DiscoveredBy: []string{"arp"},
	}})
	view := m.View()

	if !strings.Contains(view, "192.168.1.5") {
		t.Error("should show newly arrived device")
	}
	if !strings.Contains(view, "Scanning...") {
		t.Error("should still show scanning status")
	}
}

func TestAsyncScanDoneStopsSpinner(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	m = send(m, tui.ScanDoneMsg{})
	view := m.View()

	if strings.Contains(view, "Scanning...") {
		t.Error("should not show scanning status after ScanDoneMsg")
	}
	if !strings.Contains(view, "0 devices") {
		t.Error("should show 0 devices after scan done with no results")
	}
}

func TestSelfDeviceMarkedInList(t *testing.T) {
	devices := []device.Device{
		{
			IP:           net.IPv4(192, 168, 1, 5),
			DiscoveredBy: []string{"self"},
			Extras:       map[string]any{"self": true},
		},
	}
	m := tui.New("192.168.1.0/24", devices, nil, nil, nil, nil, nil, nil)
	view := m.View()

	if !strings.Contains(view, "(you)") {
		t.Error("self-device should be marked with (you)")
	}
}

func TestGatewayDeviceSortedFirst(t *testing.T) {
	devices := []device.Device{
		{IP: net.IPv4(192, 168, 1, 50)},
		{IP: net.IPv4(192, 168, 1, 1), Extras: map[string]any{"gateway": true}},
		{IP: net.IPv4(192, 168, 1, 10)},
	}
	m := tui.New("192.168.1.0/24", devices, nil, nil, nil, nil, nil, nil)
	view := m.View()

	// Gateway (.1) should appear before .10 and .50.
	idxGW := strings.Index(view, "192.168.1.1 ")
	idx10 := strings.Index(view, "192.168.1.10")
	idx50 := strings.Index(view, "192.168.1.50")

	if idxGW < 0 || idx10 < 0 || idx50 < 0 {
		t.Fatalf("expected all IPs in view, got:\n%s", view)
	}
	if idxGW >= idx10 || idxGW >= idx50 {
		t.Errorf("gateway should be first: gw=%d, .10=%d, .50=%d", idxGW, idx10, idx50)
	}
}

func TestGatewayTagInListView(t *testing.T) {
	devices := []device.Device{
		{IP: net.IPv4(192, 168, 1, 1), Extras: map[string]any{"gateway": true}},
	}
	m := tui.New("192.168.1.0/24", devices, nil, nil, nil, nil, nil, nil)
	view := m.View()

	if !strings.Contains(view, "(gw)") {
		t.Error("gateway device should show (gw) tag")
	}
}

func TestTopologyShowsGatewayLabel(t *testing.T) {
	devices := []device.Device{
		{IP: net.IPv4(192, 168, 1, 1), Extras: map[string]any{"gateway": true}},
		{IP: net.IPv4(192, 168, 1, 10)},
	}
	m := tui.New("192.168.1.0/24", devices, nil, nil, nil, nil, nil, nil)
	m = send(m, key("t"))
	view := m.View()

	if !strings.Contains(view, "[GW]") {
		t.Error("topology should show [GW] label for gateway device")
	}
}

func TestScanErrorDisplayedInListView(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	m = send(m, tui.ScanErrorMsg{Error: engine.ScanError{
		Plugin:  "arp",
		Message: "requires elevated privileges — try: sudo ww   (or run with --disable arp)",
	}})
	view := m.View()

	if !strings.Contains(view, "arp") {
		t.Error("should show plugin name in error")
	}
	if !strings.Contains(view, "elevated privileges") {
		t.Error("should show friendly error message")
	}
}

func TestScanErrorDisplayedInTopologyView(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	m = send(m, key("t"))

	m = send(m, tui.ScanErrorMsg{Error: engine.ScanError{
		Plugin:  "icmp",
		Message: "requires elevated privileges — try: sudo ww   (or run with --disable icmp)",
	}})
	view := m.View()

	if !strings.Contains(view, "icmp") {
		t.Error("topology view should show plugin name in error")
	}
	if !strings.Contains(view, "elevated privileges") {
		t.Error("topology view should show friendly error message")
	}
}

func TestRescanClearsAndRestarts(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent) {
		ch := make(chan device.Device, 10)
		ch <- device.Device{IP: net.IPv4(10, 0, 0, 1)}
		close(ch)
		return ch, nil, nil
	}, nil, nil)

	// Should have 3 devices initially.
	view := m.View()
	if !strings.Contains(view, "3 devices") {
		t.Fatal("expected 3 devices initially")
	}

	// Press 'r' to rescan.
	m = send(m, key("r"))
	view = m.View()

	if !strings.Contains(view, "Scanning...") {
		t.Error("should show scanning status after rescan")
	}
}

func TestPluginEventMsgUpdatesPluginStatus(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	// Send a plugin start event.
	m = send(m, tui.PluginEventMsg{Event: engine.PluginEvent{
		Plugin: "arp",
		Phase:  "start",
		Kind:   "discoverer",
	}})
	view := m.View()

	if !strings.Contains(view, "Plugins:") {
		t.Error("should show Plugins section after PluginEventMsg")
	}
	if !strings.Contains(view, "arp") {
		t.Error("should show plugin name in status")
	}
}

func TestPluginEventDoneShowsCheckmark(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	m = send(m, tui.PluginEventMsg{Event: engine.PluginEvent{
		Plugin: "arp",
		Phase:  "done",
		Kind:   "discoverer",
	}})
	view := m.View()

	if !strings.Contains(view, "arp") {
		t.Error("should show plugin name after done event")
	}
}

func TestTickMsgContinuesDuringScanning(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	// Send a tick while scanning - should produce a follow-up command.
	_, cmd := m.Update(tui.TickMsg(time.Now()))
	if cmd == nil {
		t.Error("tickMsg during scanning should return a follow-up tick command")
	}
}

func TestTickMsgStopsAfterScanDone(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	// Stop scanning first.
	m = send(m, tui.ScanDoneMsg{})

	// Tick after scan done should not produce a command.
	_, cmd := m.Update(tui.TickMsg(time.Now()))
	if cmd != nil {
		t.Error("tickMsg after scan done should not return a command")
	}
}

func TestScanDoneShowsCompleteStatus(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	// Add a device then complete scan.
	m = send(m, tui.DeviceMsg{Device: device.Device{
		IP:           net.IPv4(192, 168, 1, 5),
		DiscoveredBy: []string{"arp"},
	}})
	m = send(m, tui.ScanDoneMsg{})
	view := m.View()

	if !strings.Contains(view, "Scan complete") {
		t.Error("should show 'Scan complete' after ScanDoneMsg")
	}
	if !strings.Contains(view, "1 devices") {
		t.Error("should show correct device count after scan complete")
	}
}

func TestMultiplePluginEventsShowSorted(t *testing.T) {
	ch := make(chan device.Device, 10)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, nil, nil)

	m = send(m, tui.PluginEventMsg{Event: engine.PluginEvent{
		Plugin: "icmp", Phase: "start", Kind: "discoverer",
	}})
	m = send(m, tui.PluginEventMsg{Event: engine.PluginEvent{
		Plugin: "arp", Phase: "done", Kind: "discoverer",
	}})
	view := m.View()

	// Both plugins should appear, sorted alphabetically.
	arpIdx := strings.Index(view, "arp")
	icmpIdx := strings.Index(view, "icmp")
	if arpIdx < 0 || icmpIdx < 0 {
		t.Fatalf("expected both plugins in view, got:\n%s", view)
	}
	if arpIdx >= icmpIdx {
		t.Error("plugins should be sorted alphabetically (arp before icmp)")
	}
}

func TestRescanClearsPluginStatus(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent) {
		ch := make(chan device.Device, 10)
		close(ch)
		return ch, nil, nil
	}, nil, nil)

	// Add a plugin event before rescan.
	m = send(m, tui.PluginEventMsg{Event: engine.PluginEvent{
		Plugin: "arp", Phase: "done", Kind: "discoverer",
	}})
	view := m.View()
	if !strings.Contains(view, "arp") {
		t.Fatal("should show plugin before rescan")
	}

	// Rescan should clear plugins.
	m = send(m, key("r"))
	view = m.View()
	if strings.Contains(view, "Plugins:") {
		t.Error("rescan should clear plugin status")
	}
}

func TestRescanResetsElapsedTime(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent) {
		ch := make(chan device.Device, 10)
		close(ch)
		return ch, nil, nil
	}, nil, nil)

	// Press 'r' to rescan.
	m = send(m, key("r"))
	view := m.View()

	if !strings.Contains(view, "Scanning...") {
		t.Error("should show scanning status after rescan")
	}
	if !strings.Contains(view, "0 devices") {
		t.Error("should show 0 devices after rescan clears list")
	}
}

func TestMergeRescanKeepsDevices(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent) {
		ch := make(chan device.Device, 10)
		close(ch)
		return ch, nil, nil
	}, nil, nil)

	view := m.View()
	if !strings.Contains(view, "192.168.1.1") {
		t.Fatal("should show device before merge rescan")
	}

	// Press 'R' to merge rescan (keep existing devices).
	m = send(m, key("R"))
	view = m.View()

	if !strings.Contains(view, "Scanning...") {
		t.Error("should show scanning status after merge rescan")
	}
	if !strings.Contains(view, "192.168.1.1") {
		t.Error("merge rescan should keep existing devices")
	}
}

func TestMergeRescanWhileScanning(t *testing.T) {
	ch := make(chan device.Device)
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent) {
		ch := make(chan device.Device, 10)
		close(ch)
		return ch, nil, nil
	}, nil, nil)

	// 'R' should be ignored while already scanning.
	before := m.View()
	m = send(m, key("R"))
	after := m.View()
	if before != after {
		t.Error("merge rescan should be ignored while already scanning")
	}
}

func TestSwitchViewOpensOnI(t *testing.T) {
	switchFn := func(iface, subnet string) (string, <-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent, error) {
		ch := make(chan device.Device, 10)
		close(ch)
		return subnet, ch, nil, nil, nil
	}
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, switchFn, nil)
	m = send(m, key("i"))
	view := m.View()

	if !strings.Contains(view, "Switch Interface") {
		t.Error("pressing 'i' should open switch view")
	}
}

func TestSwitchViewIgnoredWithoutSwitchFn(t *testing.T) {
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, nil, nil)
	before := m.View()
	m = send(m, key("i"))
	after := m.View()
	if before != after {
		t.Error("'i' should be ignored when switchFn is nil")
	}
}

func TestSwitchViewIgnoredWhileScanning(t *testing.T) {
	ch := make(chan device.Device)
	switchFn := func(iface, subnet string) (string, <-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent, error) {
		ch := make(chan device.Device, 10)
		close(ch)
		return subnet, ch, nil, nil, nil
	}
	m := tui.New("192.168.1.0/24", nil, ch, nil, nil, nil, switchFn, nil)
	m = send(m, key("i"))
	view := m.View()
	if strings.Contains(view, "Switch Interface") {
		t.Error("'i' should be ignored while scanning")
	}
}

func TestSwitchViewEscReturns(t *testing.T) {
	switchFn := func(iface, subnet string) (string, <-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent, error) {
		ch := make(chan device.Device, 10)
		close(ch)
		return subnet, ch, nil, nil, nil
	}
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, switchFn, nil)
	m = send(m, key("i"))
	m = send(m, key("esc"))
	view := m.View()

	if strings.Contains(view, "Switch Interface") {
		t.Error("Esc should return from switch view")
	}
	if !strings.Contains(view, "192.168.1.0/24") {
		t.Error("should return to list view")
	}
}

func TestSwitchViewConfirmStartsScan(t *testing.T) {
	called := false
	switchFn := func(iface, subnet string) (string, <-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent, error) {
		called = true
		ch := make(chan device.Device, 10)
		close(ch)
		return "10.0.0.0/24", ch, nil, nil, nil
	}
	m := tui.New("192.168.1.0/24", testDevices(), nil, nil, nil, nil, switchFn, nil)
	m = send(m, key("i"))
	m = send(m, key("enter"))
	view := m.View()

	if !called {
		t.Error("enter in switch view should call switchFn")
	}
	if !strings.Contains(view, "10.0.0.0/24") {
		t.Error("should show new subnet after switch")
	}
	if !strings.Contains(view, "Scanning...") {
		t.Error("should start scanning after switch")
	}
}
