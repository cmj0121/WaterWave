package tui

import (
	"fmt"
	"strings"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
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

func isSelf(d device.Device) bool {
	if d.Extras == nil {
		return false
	}
	v, ok := d.Extras["self"]
	return ok && v == true
}

func isGateway(d device.Device) bool {
	if d.Extras == nil {
		return false
	}
	v, ok := d.Extras["gateway"]
	return ok && v == true
}

func (m listModel) view(subnet string, status string, pluginStatus string, detectStatus string, errors []engine.ScanError) string {
	var b strings.Builder

	title := fmt.Sprintf(" WaterWave ─ %s ─ %s", subnet, status)
	b.WriteString(styleHeader.Render(title))
	b.WriteString("\n")
	if pluginStatus != "" {
		b.WriteString(pluginStatus)
		b.WriteString("\n")
	}
	if detectStatus != "" {
		b.WriteString(detectStatus)
		b.WriteString("\n")
	}
	b.WriteString("\n")

	header := fmt.Sprintf("  %-17s %-19s %-14s %-12s %s",
		"IP", "MAC", "Hostname", "Vendor", "ms")
	b.WriteString(styleDim.Render(header))
	b.WriteString("\n")
	b.WriteString(styleDim.Render("  " + strings.Repeat("─", 70)))
	b.WriteString("\n")

	for i, d := range m.devices {
		hostname := truncate(deviceLabel(d), 13)
		mac := "—"
		if d.MAC != nil {
			mac = d.MAC.String()
		}
		vendor := truncate(d.Vendor, 11)
		if vendor == "" {
			vendor = "—"
		}

		tag := ""
		if isGateway(d) {
			tag = " (gw)"
		} else if isSelf(d) {
			tag = " (you)"
		}

		line := fmt.Sprintf("%-17s %-19s %-14s %-12s %d%s",
			d.IP.String(), mac, hostname, vendor, d.Latency.Milliseconds(), tag)

		if i == m.cursor {
			b.WriteString(styleSelected.Render("▶ " + line))
		} else {
			b.WriteString("  " + line)
		}
		b.WriteString("\n")
	}

	if errStr := renderErrors(errors); errStr != "" {
		b.WriteString("\n")
		b.WriteString(errStr)
	}

	b.WriteString("\n")
	b.WriteString(styleStatus.Render(" ↑↓/jk navigate  Enter detail  d detect  t topology  i switch  r rescan  R keep  q quit"))

	return b.String()
}
