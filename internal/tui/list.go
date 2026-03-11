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

	header := padRight("IP", 17) + " " + padRight("MAC", 19) + " " + padRight("Hostname", 14) + " " + padRight("Vendor", 12) + " ms"
	b.WriteString(styleDim.Render("  " + header))
	b.WriteString("\n")
	b.WriteString(styleDim.Render("  " + strings.Repeat("─", 70)))
	b.WriteString("\n")

	for i, d := range m.devices {
		hostname := truncate(deviceLabel(d), 13)
		mac := "-"
		if d.MAC != nil {
			mac = d.MAC.String()
		}
		vendor := truncate(d.Vendor, 11)
		if vendor == "" {
			vendor = "-"
		}

		tag := ""
		if isGateway(d) {
			tag = " (gw)"
		} else if isSelf(d) {
			tag = " (you)"
		}

		line := padRight(d.IP.String(), 17) + " " + padRight(mac, 19) + " " + padRight(hostname, 14) + " " + padRight(vendor, 12) + " " + fmt.Sprintf("%d%s", d.Latency.Milliseconds(), tag)

		if i == m.cursor {
			b.WriteString(styleSelected.Render("> " + line))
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
