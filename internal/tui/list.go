package tui

import (
	"fmt"
	"strings"

	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/engine"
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

func (m listModel) view(subnet string, scanning bool, errors []engine.ScanError) string {
	var b strings.Builder

	status := fmt.Sprintf("Found %d devices", len(m.devices))
	if scanning {
		status = fmt.Sprintf("Scanning... %d devices found", len(m.devices))
	}
	title := fmt.Sprintf(" Echo ─ %s ─ %s", subnet, status)
	b.WriteString(styleHeader.Render(title))
	b.WriteString("\n\n")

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
	b.WriteString(styleStatus.Render(" ↑↓/jk navigate  Enter detail  t topology  r rescan  q quit"))

	return b.String()
}
