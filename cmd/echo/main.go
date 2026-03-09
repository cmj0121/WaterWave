package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/signal"

	"github.com/alecthomas/kong"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/xrspace/echo/internal/cli"
	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/engine"
	"github.com/xrspace/echo/internal/plugin"
	"github.com/xrspace/echo/internal/plugins/arp"
	"github.com/xrspace/echo/internal/plugins/dns"
	"github.com/xrspace/echo/internal/plugins/icmp"
	"github.com/xrspace/echo/internal/plugins/oui"
	"github.com/xrspace/echo/internal/tui"
)

func main() {
	var flags cli.CLI
	kong.Parse(&flags,
		kong.Name("echo"),
		kong.Description("Discover what's on your network — right from the terminal."),
	)

	log := cli.SetupLogger(flags.Verbose)
	log.Debug().Int("verbose", flags.Verbose).Msg("starting echo")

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

	// Build engine config with self-device info.
	cfg := engine.Config{
		Subnet: subnet,
		Logger: log,
	}
	if ifaceInfo != nil {
		cfg.SelfIP = ifaceInfo.IP
		cfg.SelfMAC = ifaceInfo.Interface.HardwareAddr
	}

	// buildRegistry creates a fresh plugin registry with all plugins.
	buildRegistry := func() *plugin.Registry {
		reg := plugin.NewRegistry()

		// Discoverers.
		if ifaceInfo != nil {
			reg.RegisterDiscoverer(&arp.Discoverer{
				Timeout: flags.Timeout,
				Iface:   &ifaceInfo.Interface,
			})
		}
		reg.RegisterDiscoverer(&icmp.Discoverer{
			Timeout: flags.Timeout,
		})

		// Detectors.
		reg.RegisterDetector(&oui.Plugin{})
		reg.RegisterDetector(&dns.Detector{
			Timeout: flags.Timeout,
		})

		return reg
	}

	// startScan creates a new engine and starts scanning in the background.
	startScan := func() (<-chan device.Device, <-chan engine.ScanError, context.CancelFunc) {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		out := make(chan device.Device, 64)
		errCh := make(chan engine.ScanError, 16)
		cfg := cfg // copy to set Errors per scan
		cfg.Errors = errCh
		eng := engine.New(buildRegistry(), cfg)
		go func() {
			defer close(errCh)
			if err := eng.Run(ctx, out); err != nil {
				log.Error().Err(err).Msg("engine error")
			}
		}()
		return out, errCh, cancel
	}

	if flags.JSON {
		// JSON mode: collect all results then print.
		out, _, cancel := startScan()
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
	out, errCh, cancel := startScan()
	defer cancel()

	// scanFn is called by the TUI when user presses 'r' to rescan.
	var currentCancel = cancel
	scanFn := func() (<-chan device.Device, <-chan engine.ScanError) {
		// Cancel previous scan.
		if currentCancel != nil {
			currentCancel()
		}
		ch, ech, c := startScan()
		currentCancel = c
		return ch, ech
	}

	model := tui.New(subnet.String(), nil, out, errCh, scanFn)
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
