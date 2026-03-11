package tui

import (
	"fmt"
	"strings"

	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
)

type topologyModel struct {
	devices []device.Device
	cursor  int // index into devices; 0 is gateway
	width   int
}

func newTopologyModel(devices []device.Device) topologyModel {
	return topologyModel{
		devices: devices,
	}
}

// boxWidth is the fixed width of each device box.
const boxWidth = 12

const topoHints = " ←→/h navigate  Enter detail  d detect  l/Esc list  i switch  r rescan  R keep  q quit"

var (
	boxTop = "┌" + strings.Repeat("─", boxWidth-2) + "┐"
	boxBot = "└" + strings.Repeat("─", boxWidth-2) + "┘"
)

func (m topologyModel) view(subnet string, status string, pluginStatus string, detectStatus string, errors []engine.ScanError) string {
	if len(m.devices) == 0 {
		return "No devices found."
	}

	var b strings.Builder

	title := fmt.Sprintf(" WaterWave ─ Topology ─ %s ─ %s", subnet, status)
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

	// Gateway is always sorted to index 0 by sortDevices.
	gateway := m.devices[0]
	children := m.devices[1:]

	// Render gateway box (show "GW" prefix if identified).
	gwBox := renderBox(gateway, m.cursor == 0)
	gwLines := strings.Split(gwBox, "\n")
	totalChildrenWidth := len(children) * (boxWidth + 2)
	if totalChildrenWidth < boxWidth {
		totalChildrenWidth = boxWidth
	}
	centerPad := (totalChildrenWidth - boxWidth) / 2
	if centerPad < 0 {
		centerPad = 0
	}
	for _, line := range gwLines {
		b.WriteString(strings.Repeat(" ", centerPad+4))
		b.WriteString(line)
		b.WriteString("\n")
	}

	if len(children) == 0 {
		if errStr := renderErrors(errors); errStr != "" {
			b.WriteString("\n")
			b.WriteString(errStr)
		}
		b.WriteString("\n")
		b.WriteString(styleStatus.Render(topoHints))
		return b.String()
	}

	// Connector from gateway down.
	connPad := centerPad + 4 + boxWidth/2
	b.WriteString(strings.Repeat(" ", connPad))
	b.WriteString(styleDim.Render("│"))
	b.WriteString("\n")

	// Pre-compute child center positions for O(1) lookup.
	firstBoxCenter := 4 + boxWidth/2
	lastBoxCenter := 4 + (len(children)-1)*(boxWidth+2) + boxWidth/2
	childCenters := make(map[int]bool, len(children))
	for ci := range children {
		childCenters[4+ci*(boxWidth+2)+boxWidth/2] = true
	}

	if len(children) == 1 {
		b.WriteString(strings.Repeat(" ", firstBoxCenter))
		b.WriteString(styleDim.Render("│"))
		b.WriteString("\n")
	} else {
		// Horizontal connector line.
		var connLine strings.Builder
		connLine.WriteString(strings.Repeat(" ", firstBoxCenter))
		for i := firstBoxCenter; i <= lastBoxCenter; i++ {
			switch {
			case i == firstBoxCenter:
				connLine.WriteString("├")
			case i == lastBoxCenter:
				connLine.WriteString("┤")
			case i == connPad:
				connLine.WriteString("┴")
			case childCenters[i]:
				connLine.WriteString("┬")
			default:
				connLine.WriteString("─")
			}
		}
		b.WriteString(styleDim.Render(connLine.String()))
		b.WriteString("\n")

		// Vertical drops to each child.
		var dropLine strings.Builder
		for i := 0; i <= lastBoxCenter; i++ {
			if childCenters[i] {
				dropLine.WriteString("│")
			} else {
				dropLine.WriteString(" ")
			}
		}
		b.WriteString(styleDim.Render(dropLine.String()))
		b.WriteString("\n")
	}

	// Render child boxes side by side.
	childBoxes := make([][]string, len(children))
	maxLines := 0
	for i, child := range children {
		box := renderBox(child, m.cursor == i+1)
		lines := strings.Split(box, "\n")
		childBoxes[i] = lines
		if len(lines) > maxLines {
			maxLines = len(lines)
		}
	}

	for line := 0; line < maxLines; line++ {
		b.WriteString("    ")
		for i, boxLines := range childBoxes {
			if i > 0 {
				b.WriteString("  ")
			}
			if line < len(boxLines) {
				b.WriteString(boxLines[line])
			} else {
				b.WriteString(strings.Repeat(" ", boxWidth))
			}
		}
		b.WriteString("\n")
	}

	if errStr := renderErrors(errors); errStr != "" {
		b.WriteString("\n")
		b.WriteString(errStr)
	}

	b.WriteString("\n")
	b.WriteString(styleStatus.Render(topoHints))

	return b.String()
}

func renderBox(d device.Device, selected bool) string {
	style := styleNormal
	if selected {
		style = styleSelected
	}

	label := truncate(deviceLabel(d), boxWidth-2)
	ip := shortIP(d)

	// Show role or vendor in the third line.
	thirdLine := truncate(d.Vendor, boxWidth-2)
	if isGateway(d) {
		thirdLine = "[GW]"
	} else if isSelf(d) {
		thirdLine = "[you]"
	} else if os, ok := d.Extras["os"]; ok {
		if s, ok := os.(string); ok && thirdLine == "" {
			thirdLine = truncate(s, boxWidth-2)
		}
	}

	w := boxWidth - 2
	return style.Render(fmt.Sprintf("%s\n│%s│\n│%s│\n│%s│\n%s",
		boxTop,
		padRight(label, w),
		padRight(ip, w),
		padRight(thirdLine, w),
		boxBot,
	))
}

func shortIP(d device.Device) string {
	ip := d.IP.String()
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return "." + parts[3]
	}
	return ip
}
