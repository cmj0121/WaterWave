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

	// Set up plugin registry.
	reg := plugin.NewRegistry()

	if ifaceInfo != nil {
		reg.RegisterDiscoverer(&arp.Discoverer{
			Timeout: flags.Timeout,
			Iface:   &ifaceInfo.Interface,
		})
	}

	// Build engine config with self-device info.
	cfg := engine.Config{
		Subnet: subnet,
		Logger: log,
	}
	if ifaceInfo != nil {
		cfg.SelfIP = ifaceInfo.IP
		cfg.SelfMAC = ifaceInfo.Interface.HardwareAddr
	}

	eng := engine.New(reg, cfg)

	// Run scan with cancellation support.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	out := make(chan device.Device, 64)
	go func() {
		if err := eng.Run(ctx, out); err != nil {
			log.Error().Err(err).Msg("engine error")
		}
	}()

	if flags.JSON {
		// JSON mode: collect all results then print.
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
	model := tui.New(subnet.String(), nil, out)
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
