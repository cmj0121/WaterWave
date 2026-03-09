package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/xrspace/echo/internal/engine"
)

var (
	styleHeader   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	styleSelected = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("10"))
	styleNormal   = lipgloss.NewStyle().Foreground(lipgloss.Color("15"))
	styleDim      = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	styleStatus   = lipgloss.NewStyle().Foreground(lipgloss.Color("14"))
	styleSection  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("11"))
	styleLabel    = lipgloss.NewStyle().Foreground(lipgloss.Color("8")).Width(16)
	styleError    = lipgloss.NewStyle().Foreground(lipgloss.Color("9"))
)

// renderErrors formats scan errors for display.
func renderErrors(errors []engine.ScanError) string {
	if len(errors) == 0 {
		return ""
	}
	var b strings.Builder
	for _, e := range errors {
		b.WriteString(styleError.Render(fmt.Sprintf("  ⚠ %s: %s", e.Plugin, e.Message)))
		b.WriteString("\n")
	}
	return b.String()
}

// truncate shortens s to max characters, appending "…" if truncated.
func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max-1] + "…"
	}
	return s
}

// deviceLabel returns the first hostname or a fallback dash.
func deviceLabel(hostnames []string) string {
	if len(hostnames) > 0 {
		return hostnames[0]
	}
	return "—"
}
