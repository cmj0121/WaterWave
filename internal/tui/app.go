package tui

import (
	"bytes"
	"sort"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/xrspace/echo/internal/device"
)

type viewMode int

const (
	viewList viewMode = iota
	viewTopology
	viewDetail
)

// Model is the top-level Bubble Tea model.
type Model struct {
	mode     viewMode
	prevMode viewMode
	subnet   string
	list     listModel
	topology topologyModel
	detail   detailModel
	width    int
	height   int
}

// New creates a new TUI model with the given devices.
func New(subnet string, devices []device.Device) Model {
	sortDevices(devices)
	return Model{
		mode:     viewList,
		subnet:   subnet,
		list:     newListModel(devices),
		topology: newTopologyModel(devices),
	}
}

func sortDevices(devices []device.Device) {
	sort.Slice(devices, func(i, j int) bool {
		a := devices[i].IP.To4()
		b := devices[j].IP.To4()
		if a == nil || b == nil {
			return devices[i].IP.String() < devices[j].IP.String()
		}
		return bytes.Compare(a, b) < 0
	})
}

// selectedDevice returns the currently highlighted device from the active view.
func (m Model) selectedDevice() *device.Device {
	switch m.mode {
	case viewList:
		return deviceAt(m.list.devices, m.list.cursor)
	case viewTopology:
		return deviceAt(m.topology.devices, m.topology.cursor)
	}
	return nil
}

func deviceAt(devices []device.Device, cursor int) *device.Device {
	if len(devices) == 0 {
		return nil
	}
	return &devices[cursor]
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	return nil
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.list.width = msg.Width
		m.list.height = msg.Height
		m.topology.width = msg.Width
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		}

		switch m.mode {
		case viewList:
			return m.updateList(msg)
		case viewTopology:
			return m.updateTopology(msg)
		case viewDetail:
			return m.updateDetail(msg)
		}
	}
	return m, nil
}

func (m Model) updateList(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		if m.list.cursor > 0 {
			m.list.cursor--
		}
	case "down", "j":
		if m.list.cursor < len(m.list.devices)-1 {
			m.list.cursor++
		}
	case "enter":
		if d := m.selectedDevice(); d != nil {
			m.detail = newDetailModel(*d)
			m.prevMode = viewList
			m.mode = viewDetail
		}
	case "t":
		m.prevMode = viewList
		m.mode = viewTopology
	}
	return m, nil
}

func (m Model) updateTopology(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "left", "h":
		if m.topology.cursor > 0 {
			m.topology.cursor--
		}
	case "right", "l":
		if m.topology.cursor < len(m.topology.devices)-1 {
			m.topology.cursor++
		}
	case "up", "k":
		m.topology.cursor = 0 // jump to gateway
	case "down", "j":
		if m.topology.cursor == 0 && len(m.topology.devices) > 1 {
			m.topology.cursor = 1
		}
	case "enter":
		if d := m.selectedDevice(); d != nil {
			m.detail = newDetailModel(*d)
			m.prevMode = viewTopology
			m.mode = viewDetail
		}
	}
	return m, nil
}

func (m Model) updateDetail(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "b":
		m.mode = m.prevMode
	}
	return m, nil
}

// View implements tea.Model.
func (m Model) View() string {
	switch m.mode {
	case viewList:
		return m.list.view(m.subnet)
	case viewTopology:
		return m.topology.view(m.subnet)
	case viewDetail:
		return m.detail.view()
	}
	return ""
}
