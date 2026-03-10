package cli

import (
	"os"
	"time"

	"github.com/alecthomas/kong"
	"github.com/rs/zerolog"
)

// CLI defines the command-line flags parsed by Kong.
type CLI struct {
	Subnet    string        `help:"Subnet to scan in CIDR notation (e.g. 192.168.1.0/24)." short:"s"`
	Interface string        `help:"Network interface to use." short:"i"`
	Timeout   time.Duration `help:"Per-host timeout." default:"2s" short:"T"`
	JSON      bool          `help:"Output JSON instead of TUI."`
	Plugins   bool          `help:"List registered plugins."`
	Disable   string        `help:"Comma-separated plugins to disable."`
	Only      string        `help:"Comma-separated plugins to run exclusively."`
	Verbose   int           `help:"Verbose logging (-v info, -vv debug)." short:"v" type:"counter"`
	Version   kong.VersionFlag `help:"Show version." short:"V"`
}

// SetupLogger configures zerolog based on the verbose flag.
func SetupLogger(verbose int) zerolog.Logger {
	level := zerolog.WarnLevel
	switch {
	case verbose >= 2:
		level = zerolog.DebugLevel
	case verbose == 1:
		level = zerolog.InfoLevel
	}

	return zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr}).
		With().
		Timestamp().
		Logger().
		Level(level)
}
