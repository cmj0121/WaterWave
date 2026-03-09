package tui

import "github.com/charmbracelet/lipgloss"

var (
	styleHeader   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	styleSelected = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("10"))
	styleNormal   = lipgloss.NewStyle().Foreground(lipgloss.Color("15"))
	styleDim      = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	styleStatus   = lipgloss.NewStyle().Foreground(lipgloss.Color("14"))
	styleSection  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("11"))
	styleLabel    = lipgloss.NewStyle().Foreground(lipgloss.Color("8")).Width(16)
)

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
