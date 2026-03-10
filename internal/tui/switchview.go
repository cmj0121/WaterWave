package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/xrspace/waterwave/internal/engine"
)

// ifaceItem represents a selectable network interface.
type ifaceItem struct {
	Name   string
	IP     string
	Subnet string
}

type switchModel struct {
	items      []ifaceItem
	cursor     int
	subnetInput textinput.Model
	editSubnet bool // true when editing custom subnet
}

func newSwitchModel() switchModel {
	ti := textinput.New()
	ti.Placeholder = "e.g. 10.0.0.0/24"
	ti.CharLimit = 40
	ti.Width = 30

	ifaces := engine.ListInterfaces()
	items := make([]ifaceItem, len(ifaces))
	for i, info := range ifaces {
		items[i] = ifaceItem{
			Name:   info.Interface.Name,
			IP:     info.IP.String(),
			Subnet: info.Network.String(),
		}
	}

	return switchModel{
		items:       items,
		subnetInput: ti,
	}
}

// selectedIface returns the interface name of the currently highlighted item.
func (m switchModel) selectedIface() string {
	if len(m.items) == 0 {
		return ""
	}
	return m.items[m.cursor].Name
}

// selectedSubnet returns the subnet: custom input if non-empty, otherwise the interface's subnet.
func (m switchModel) selectedSubnet() string {
	if v := strings.TrimSpace(m.subnetInput.Value()); v != "" {
		return v
	}
	if len(m.items) == 0 {
		return ""
	}
	return m.items[m.cursor].Subnet
}

func (m switchModel) view() string {
	var b strings.Builder

	b.WriteString(styleHeader.Render(" Switch Interface / Subnet"))
	b.WriteString("\n\n")

	if len(m.items) == 0 {
		b.WriteString("  No active interfaces found.\n")
	} else {
		b.WriteString(styleDim.Render("  Select interface:"))
		b.WriteString("\n")
		for i, item := range m.items {
			line := fmt.Sprintf("%-12s  %-16s  %s", item.Name, item.IP, item.Subnet)
			if i == m.cursor {
				b.WriteString(styleSelected.Render("  ▶ " + line))
			} else {
				b.WriteString("    " + line)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("\n")
	var label string
	if m.editSubnet {
		label = styleSelected.Render("  Subnet override: ")
	} else {
		label = styleDim.Render("  Subnet override: ")
	}
	b.WriteString(label)
	b.WriteString(m.subnetInput.View())
	b.WriteString("\n")

	b.WriteString("\n")
	b.WriteString(styleStatus.Render(" ↑↓/jk select  Tab subnet input  Enter confirm  Esc cancel"))

	return b.String()
}
