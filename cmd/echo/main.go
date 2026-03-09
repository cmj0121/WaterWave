package main

import (
	"fmt"
	"os"

	"github.com/alecthomas/kong"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/xrspace/echo/internal/cli"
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

	subnet := flags.Subnet
	if subnet == "" {
		subnet = "192.168.1.0/24" // TODO: auto-detect
		log.Info().Str("subnet", subnet).Msg("no subnet specified, using default")
	}

	// Use mock devices for now.
	devices := tui.MockDevices()
	log.Info().Int("count", len(devices)).Msg("loaded mock devices")

	if flags.JSON {
		// TODO: implement JSON output
		fmt.Println("JSON output not yet implemented")
		os.Exit(0)
	}

	model := tui.New(subnet, devices)
	p := tea.NewProgram(model, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		log.Fatal().Err(err).Msg("TUI error")
	}
}
