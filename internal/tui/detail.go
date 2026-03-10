package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/xrspace/waterwave/internal/device"
)

type detailModel struct {
	device    device.Device
	extraKeys []string // pre-sorted keys from Extras
}

func newDetailModel(d device.Device) detailModel {
	keys := make([]string, 0, len(d.Extras))
	for k := range d.Extras {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return detailModel{device: d, extraKeys: keys}
}

func (m detailModel) view(detectStatus string) string {
	var b strings.Builder

	b.WriteString(styleHeader.Render(" Device Detail"))
	b.WriteString("\n")
	if detectStatus != "" {
		b.WriteString(detectStatus)
		b.WriteString("\n")
	}
	b.WriteString("\n")

	d := m.device

	row := func(label, value string) {
		b.WriteString("  ")
		b.WriteString(styleLabel.Render(label))
		b.WriteString(styleNormal.Render(value))
		b.WriteString("\n")
	}

	row("IP", d.IP.String())
	if d.MAC != nil {
		row("MAC", d.MAC.String())
	}
	if d.Vendor != "" {
		row("Vendor", d.Vendor)
	}
	if len(d.Hostnames) > 0 {
		row("Hostnames", strings.Join(d.Hostnames, ", "))
	}
	row("Latency", fmt.Sprintf("%dms", d.Latency.Milliseconds()))
	row("First Seen", d.FirstSeen.Format("2006-01-02 15:04:05"))
	if len(d.DiscoveredBy) > 0 {
		row("Found By", strings.Join(d.DiscoveredBy, ", "))
	}

	if len(m.extraKeys) > 0 {
		b.WriteString("\n")
		b.WriteString("  ")
		b.WriteString(styleSection.Render("── Plugin Details " + strings.Repeat("─", 40)))
		b.WriteString("\n")

		for _, k := range m.extraKeys {
			row(k, fmt.Sprintf("%v", d.Extras[k]))
		}
	}

	b.WriteString("\n")
	b.WriteString(styleStatus.Render(" Esc/b back  d detect  q quit"))

	return b.String()
}
