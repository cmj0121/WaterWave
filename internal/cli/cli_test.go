package cli_test

import (
	"testing"

	"github.com/rs/zerolog"
	"github.com/xrspace/waterwave/internal/cli"
)

func TestSetupLoggerVerboseLevels(t *testing.T) {
	tests := []struct {
		verbose int
		want    zerolog.Level
	}{
		{0, zerolog.WarnLevel},
		{1, zerolog.InfoLevel},
		{2, zerolog.DebugLevel},
		{3, zerolog.DebugLevel},
	}

	for _, tt := range tests {
		log := cli.SetupLogger(tt.verbose)
		if log.GetLevel() != tt.want {
			t.Errorf("SetupLogger(%d) level = %v, want %v", tt.verbose, log.GetLevel(), tt.want)
		}
	}
}
