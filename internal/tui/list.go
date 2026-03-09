package tui

import (
	"fmt"
	"strings"

	"github.com/xrspace/echo/internal/device"
)

type listModel struct {
	devices []device.Device
	cursor  int
	width   int
	height  int
}

func newListModel(devices []device.Device) listModel {
	return listModel{
		devices: devices,
	}
}

func (m listModel) view(subnet string) string {
	var b strings.Builder

	title := fmt.Sprintf(" Echo ─ %s ─ Found %d devices", subnet, len(m.devices))
	b.WriteString(styleHeader.Render(title))
	b.WriteString("\n\n")

	header := fmt.Sprintf("  %-17s %-19s %-14s %-12s %s",
		"IP", "MAC", "Hostname", "Vendor", "ms")
	b.WriteString(styleDim.Render(header))
	b.WriteString("\n")
	b.WriteString(styleDim.Render("  " + strings.Repeat("─", 70)))
	b.WriteString("\n")

	for i, d := range m.devices {
		hostname := truncate(deviceLabel(d.Hostnames), 13)
		mac := "—"
		if d.MAC != nil {
			mac = d.MAC.String()
		}
		vendor := truncate(d.Vendor, 11)
		if vendor == "" {
			vendor = "—"
		}

		line := fmt.Sprintf("%-17s %-19s %-14s %-12s %d",
			d.IP.String(), mac, hostname, vendor, d.Latency.Milliseconds())

		if i == m.cursor {
			b.WriteString(styleSelected.Render("▶ " + line))
		} else {
			b.WriteString("  " + line)
		}
		b.WriteString("\n")
	}

	b.WriteString("\n")
	b.WriteString(styleStatus.Render(" ↑↓/jk navigate  Enter detail  t topology  r rescan  q quit"))

	return b.String()
}
