package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/alecthomas/kong"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/xrspace/waterwave/internal/cli"
	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
	"github.com/xrspace/waterwave/internal/plugin"
	"github.com/xrspace/waterwave/internal/plugins/arp"
	"github.com/xrspace/waterwave/internal/plugins/dhcplease"
	"github.com/xrspace/waterwave/internal/plugins/dns"
	"github.com/xrspace/waterwave/internal/plugins/ftpbanner"
	"github.com/xrspace/waterwave/internal/plugins/httptitle"
	"github.com/xrspace/waterwave/internal/plugins/icmp"
	"github.com/xrspace/waterwave/internal/plugins/ipp"
	"github.com/xrspace/waterwave/internal/plugins/lldp"
	"github.com/xrspace/waterwave/internal/plugins/llmnr"
	"github.com/xrspace/waterwave/internal/plugins/mdns"
	"github.com/xrspace/waterwave/internal/plugins/ndp"
	"github.com/xrspace/waterwave/internal/plugins/netbios"
	"github.com/xrspace/waterwave/internal/plugins/osdetect"
	"github.com/xrspace/waterwave/internal/plugins/oui"
	"github.com/xrspace/waterwave/internal/plugins/portscan"
	"github.com/xrspace/waterwave/internal/plugins/smb"
	"github.com/xrspace/waterwave/internal/plugins/snmp"
	"github.com/xrspace/waterwave/internal/plugins/ssdp"
	"github.com/xrspace/waterwave/internal/plugins/sshbanner"
	"github.com/xrspace/waterwave/internal/plugins/telnetbanner"
	"github.com/xrspace/waterwave/internal/plugins/tlscert"
	"github.com/xrspace/waterwave/internal/plugins/upnp"
	"github.com/xrspace/waterwave/internal/plugins/vendorhint"
	"github.com/xrspace/waterwave/internal/plugins/wsd"
	"github.com/xrspace/waterwave/internal/tui"
)

// version and commit are set at build time via -ldflags.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	var flags cli.CLI
	kong.Parse(&flags,
		kong.Name("ww"),
		kong.Description("Discover what's on your network — right from the terminal."),
		kong.Vars{"version": version + " (" + commit + ")"},
	)

	log := cli.SetupLogger(flags.Verbose)
	log.Debug().Int("verbose", flags.Verbose).Msg("starting waterwave")

	// Detect network interface (always needed for ARP).
	ifaceInfo, ifaceErr := engine.DetectInterface(flags.Interface)

	// Determine subnet: explicit flag or auto-detect from interface.
	var subnet net.IPNet
	if flags.Subnet != "" {
		_, parsed, err := net.ParseCIDR(flags.Subnet)
		if err != nil {
			log.Fatal().Err(err).Str("subnet", flags.Subnet).Msg("invalid subnet")
		}
		subnet = *parsed
		if ifaceErr != nil {
			log.Warn().Err(ifaceErr).Msg("could not detect interface, ARP may not work")
		}
	} else {
		if ifaceErr != nil {
			log.Fatal().Err(ifaceErr).Msg("could not detect network interface")
		}
		subnet = ifaceInfo.Network
	}

	log.Info().
		Str("subnet", subnet.String()).
		Str("interface", ifaceName(ifaceInfo)).
		Msg("scan target")

	// Detect default gateway.
	gatewayIP, gwErr := engine.DetectGateway()
	if gwErr != nil {
		log.Warn().Err(gwErr).Msg("could not detect gateway")
	} else {
		log.Info().Str("gateway", gatewayIP.String()).Msg("detected gateway")
	}

	// Build engine config with self-device info.
	cfg := engine.Config{
		Subnet:    subnet,
		GatewayIP: gatewayIP,
		Logger:    log,
	}
	if ifaceInfo != nil {
		cfg.SelfIP = ifaceInfo.IP
		cfg.SelfMAC = ifaceInfo.Interface.HardwareAddr
	}

	// Parse --disable and --only into lookup sets.
	disabled := parseCSV(flags.Disable)
	only := parseCSV(flags.Only)

	// Plugins that are off by default; use --only to enable them.
	defaultDisabled := map[string]bool{
		"http-title": true,
		"tls-cert":   true,
		"ndp":        true,
		"lldp":       true,
	}

	enabled := func(name string) bool {
		if len(only) > 0 {
			return only[name]
		}
		if disabled[name] {
			return false
		}
		return !defaultDisabled[name]
	}

	// buildRegistry creates a fresh plugin registry with all plugins.
	buildRegistry := func() *plugin.Registry {
		reg := plugin.NewRegistry()

		// Discoverers.
		if ifaceInfo != nil && enabled("arp") {
			reg.RegisterDiscoverer(&arp.Discoverer{
				Timeout: flags.Timeout,
				Iface:   &ifaceInfo.Interface,
			})
		}
		if enabled("icmp") {
			reg.RegisterDiscoverer(&icmp.Discoverer{
				Timeout: flags.Timeout,
			})
		}
		if enabled("mdns") {
			reg.RegisterDiscoverer(&mdns.Discoverer{
				Timeout: flags.Timeout,
			})
		}
		if enabled("ssdp") {
			reg.RegisterDiscoverer(&ssdp.Discoverer{
				Timeout: flags.Timeout,
			})
		}
		if enabled("dhcp-lease") {
			reg.RegisterDiscoverer(&dhcplease.Discoverer{})
		}
		if enabled("wsd") {
			reg.RegisterDiscoverer(&wsd.Discoverer{
				Timeout: flags.Timeout,
			})
		}
		if ifaceInfo != nil && enabled("lldp") {
			reg.RegisterDiscoverer(&lldp.Discoverer{
				Timeout: flags.Timeout,
				Iface:   &ifaceInfo.Interface,
			})
		}
		if enabled("ndp") {
			reg.RegisterDiscoverer(&ndp.Discoverer{
				Timeout: flags.Timeout,
			})
		}

		// Detectors.
		if enabled("oui") {
			reg.RegisterDetector(&oui.Plugin{})
		}
		if enabled("os-detect") {
			reg.RegisterDetector(&osdetect.Detector{})
		}
		if enabled("dns") {
			reg.RegisterDetector(&dns.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("netbios") {
			reg.RegisterDetector(&netbios.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("mdns-services") {
			reg.RegisterDetector(&mdns.ServiceDetector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("portscan") {
			reg.RegisterDetector(&portscan.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("http-title") {
			reg.RegisterDetector(&httptitle.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("ssh-banner") {
			reg.RegisterDetector(&sshbanner.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("llmnr") {
			reg.RegisterDetector(&llmnr.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("snmp") {
			reg.RegisterDetector(&snmp.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("tls-cert") {
			reg.RegisterDetector(&tlscert.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("upnp") {
			reg.RegisterDetector(&upnp.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("ipp") {
			reg.RegisterDetector(&ipp.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("telnet-banner") {
			reg.RegisterDetector(&telnetbanner.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("ftp-banner") {
			reg.RegisterDetector(&ftpbanner.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("smb") {
			reg.RegisterDetector(&smb.Detector{
				Timeout: flags.Timeout,
			})
		}
		if enabled("vendor-hint") {
			reg.RegisterDetector(&vendorhint.Detector{})
		}

		return reg
	}

	if flags.Plugins {
		// Temporarily enable all plugins for listing.
		origOnly := only
		only = nil
		origDisabled := disabled
		disabled = nil
		origDefault := defaultDisabled
		defaultDisabled = nil
		reg := buildRegistry()
		only = origOnly
		disabled = origDisabled
		defaultDisabled = origDefault

		fmt.Println("Discoverers:")
		for _, d := range reg.Discoverers() {
			m := d.Metadata()
			tag := ""
			if !enabled(m.Name) {
				tag = "  (disabled)"
			}
			fmt.Printf("  %-14s  priority=%-3d  provides=%v%s\n", m.Name, m.Priority, m.Provides, tag)
		}
		fmt.Println("Detectors:")
		for _, d := range reg.Detectors() {
			m := d.Metadata()
			tag := ""
			if !enabled(m.Name) {
				if defaultDisabled[m.Name] {
					tag = "  (off by default)"
				} else {
					tag = "  (disabled)"
				}
			}
			fmt.Printf("  %-14s  priority=%-3d  provides=%v%s\n", m.Name, m.Priority, m.Provides, tag)
		}
		return
	}

	// startScan creates a new engine and starts scanning in the background.
	startScan := func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent, context.CancelFunc) {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		out := make(chan device.Device, 64)
		errCh := make(chan engine.ScanError, 16)
		evCh := make(chan engine.PluginEvent, 32)
		cfg := cfg // copy to set channels per scan
		cfg.Errors = errCh
		cfg.Events = evCh
		eng := engine.New(buildRegistry(), cfg)
		go func() {
			defer close(errCh)
			defer close(evCh)
			if err := eng.Run(ctx, out); err != nil {
				log.Error().Err(err).Msg("engine error")
			}
		}()
		return out, errCh, evCh, cancel
	}

	if flags.JSON {
		// JSON mode: collect all results then print.
		out, _, _, cancel := startScan()
		defer cancel()
		var devices []device.Device
		for d := range out {
			log.Debug().Str("ip", d.IP.String()).Msg("discovered device")
			devices = append(devices, d)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(devices); err != nil {
			log.Fatal().Err(err).Msg("json encode error")
		}
		return
	}

	// TUI mode: stream devices in real-time.
	out, errCh, evCh, cancel := startScan()
	defer cancel()

	// scanFn is called by the TUI when user presses 'r' to rescan.
	var currentCancel = cancel
	scanFn := func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent) {
		// Cancel previous scan.
		if currentCancel != nil {
			currentCancel()
		}
		ch, ech, ev, c := startScan()
		currentCancel = c
		return ch, ech, ev
	}

	// switchFn is called by the TUI when user presses 'i' to switch interface/subnet.
	switchFn := func(ifaceName string, subnetStr string) (string, <-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent, error) {
		// Cancel any previous scan.
		if currentCancel != nil {
			currentCancel()
		}

		// Re-detect interface.
		newIface, err := engine.DetectInterface(ifaceName)
		if err != nil {
			return "", nil, nil, nil, fmt.Errorf("interface %q: %w", ifaceName, err)
		}
		ifaceInfo = newIface

		// Determine new subnet.
		if subnetStr != "" {
			_, parsed, err := net.ParseCIDR(subnetStr)
			if err != nil {
				return "", nil, nil, nil, fmt.Errorf("invalid subnet %q: %w", subnetStr, err)
			}
			subnet = *parsed
		} else {
			subnet = ifaceInfo.Network
		}

		// Update engine config.
		cfg.Subnet = subnet
		cfg.SelfIP = ifaceInfo.IP
		cfg.SelfMAC = ifaceInfo.Interface.HardwareAddr

		// Re-detect gateway.
		if gw, err := engine.DetectGateway(); err == nil {
			cfg.GatewayIP = gw
		}

		ch, ech, ev, c := startScan()
		currentCancel = c
		return subnet.String(), ch, ech, ev, nil
	}

	// detectFn is called by the TUI when user presses 'd' to re-detect a device.
	detectFn := func(d device.Device) device.Device {
		// Clear detector-produced fields so detectors run fresh.
		d.Vendor = ""
		d.Hostnames = nil
		preserved := make(map[string]any)
		for _, key := range []string{"gateway", "self"} {
			if v, ok := d.Extras[key]; ok {
				preserved[key] = v
			}
		}
		d.Extras = preserved

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		reg := buildRegistry()
		detectCfg := cfg
		detectCfg.Errors = nil
		detectCfg.Events = nil
		eng := engine.New(reg, detectCfg)
		eng.RunDetectors(ctx, &d)
		return d
	}

	model := tui.New(subnet.String(), nil, out, errCh, evCh, scanFn, switchFn, detectFn)
	p := tea.NewProgram(model, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		log.Fatal().Err(err).Msg("TUI error")
	}
}

func ifaceName(info *engine.InterfaceInfo) string {
	if info == nil {
		return "unknown"
	}
	return info.Interface.Name
}

// parseCSV splits a comma-separated string into a set of trimmed, lowercased names.
func parseCSV(s string) map[string]bool {
	m := make(map[string]bool)
	for _, part := range strings.Split(s, ",") {
		name := strings.TrimSpace(strings.ToLower(part))
		if name != "" {
			m[name] = true
		}
	}
	return m
}
