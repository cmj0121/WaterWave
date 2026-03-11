package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
)

func init() {
	// Disable EastAsian ambiguous-width override. CJK ideographs (Wide category)
	// are always 2 cells regardless, but ambiguous chars like ' … — are 1 cell
	// in virtually all terminals. Auto-detection often gets this wrong on macOS.
	runewidth.DefaultCondition.EastAsianWidth = false
}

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

// truncate shortens s to max display-width cells, appending "…" if truncated.
func truncate(s string, max int) string {
	return runewidth.Truncate(s, max, "..")
}

// padRight pads s with spaces to exactly width display cells.
func padRight(s string, width int) string {
	return runewidth.FillRight(s, width)
}

// deviceLabel returns the first hostname, or the HTTP title, or a dash.
func deviceLabel(d device.Device) string {
	if len(d.Hostnames) > 0 {
		return d.Hostnames[0]
	}
	if d.Extras != nil {
		if title, ok := d.Extras["http.title"]; ok {
			if s, ok := title.(string); ok && s != "" {
				return s
			}
		}
	}
	return "-"
}
