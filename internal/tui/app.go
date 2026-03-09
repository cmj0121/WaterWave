package tui

import (
	"bytes"
	"sort"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/xrspace/echo/internal/device"
	"github.com/xrspace/echo/internal/engine"
)

type viewMode int

const (
	viewList viewMode = iota
	viewTopology
	viewDetail
)

// DeviceMsg is sent when a new device is discovered during scanning.
type DeviceMsg struct{ Device device.Device }

// ScanDoneMsg is sent when the scan completes.
type ScanDoneMsg struct{}

// ScanErrorMsg is sent when a plugin reports a non-fatal error.
type ScanErrorMsg struct{ Error engine.ScanError }

// ScanFunc starts a new scan and returns a device channel and an error channel.
type ScanFunc func() (<-chan device.Device, <-chan engine.ScanError)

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
	scanning bool
	deviceCh <-chan device.Device       // nil when not scanning async
	errorCh  <-chan engine.ScanError    // nil when not scanning async
	scanFn   ScanFunc                   // nil if rescan not supported
	errors   []engine.ScanError         // accumulated scan errors
}

// New creates a new TUI model. If deviceCh is non-nil, devices stream in
// asynchronously and a spinner is shown. If nil, devices is used directly.
// scanFn is called when the user presses 'r' to rescan.
func New(subnet string, devices []device.Device, deviceCh <-chan device.Device, errorCh <-chan engine.ScanError, scanFn ScanFunc) Model {
	scanning := deviceCh != nil
	if !scanning {
		sortDevices(devices)
	}
	return Model{
		mode:     viewList,
		subnet:   subnet,
		list:     newListModel(devices),
		topology: newTopologyModel(devices),
		scanning: scanning,
		deviceCh: deviceCh,
		errorCh:  errorCh,
		scanFn:   scanFn,
	}
}

func sortDevices(devices []device.Device) {
	sort.Slice(devices, func(i, j int) bool {
		// Gateway always first.
		gi := isGateway(devices[i])
		gj := isGateway(devices[j])
		if gi != gj {
			return gi
		}
		// Self-device second.
		si := isSelf(devices[i])
		sj := isSelf(devices[j])
		if si != sj {
			return si
		}
		// Then by IP.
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

// waitForDevice returns a command that reads the next device from the channel.
func waitForDevice(ch <-chan device.Device) tea.Cmd {
	return func() tea.Msg {
		d, ok := <-ch
		if !ok {
			return ScanDoneMsg{}
		}
		return DeviceMsg{Device: d}
	}
}

// waitForError returns a command that reads the next error from the channel.
func waitForError(ch <-chan engine.ScanError) tea.Cmd {
	if ch == nil {
		return nil
	}
	return func() tea.Msg {
		se, ok := <-ch
		if !ok {
			return nil
		}
		return ScanErrorMsg{Error: se}
	}
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	if m.deviceCh != nil {
		return tea.Batch(waitForDevice(m.deviceCh), waitForError(m.errorCh))
	}
	return nil
}

// startRescan clears devices and starts a new scan.
func (m *Model) startRescan() tea.Cmd {
	if m.scanFn == nil || m.scanning {
		return nil
	}
	m.list.devices = nil
	m.list.cursor = 0
	m.topology.devices = nil
	m.topology.cursor = 0
	m.errors = nil
	m.scanning = true
	m.deviceCh, m.errorCh = m.scanFn()
	return tea.Batch(waitForDevice(m.deviceCh), waitForError(m.errorCh))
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

	case DeviceMsg:
		m.list.devices = appendAndSort(m.list.devices, msg.Device)
		m.topology.devices = m.list.devices
		// Keep cursor in bounds.
		if m.list.cursor >= len(m.list.devices) {
			m.list.cursor = len(m.list.devices) - 1
		}
		if m.topology.cursor >= len(m.topology.devices) {
			m.topology.cursor = len(m.topology.devices) - 1
		}
		return m, waitForDevice(m.deviceCh)

	case ScanErrorMsg:
		m.errors = append(m.errors, msg.Error)
		return m, waitForError(m.errorCh)

	case ScanDoneMsg:
		m.scanning = false
		m.deviceCh = nil
		m.errorCh = nil
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "r":
			if cmd := m.startRescan(); cmd != nil {
				return m, cmd
			}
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

// appendAndSort adds a device (or updates an existing one by IP) and re-sorts.
func appendAndSort(devices []device.Device, d device.Device) []device.Device {
	for i, existing := range devices {
		if existing.IP.Equal(d.IP) {
			devices[i] = d
			return devices
		}
	}
	devices = append(devices, d)
	sortDevices(devices)
	return devices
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
	case "right":
		if m.topology.cursor < len(m.topology.devices)-1 {
			m.topology.cursor++
		}
	case "l":
		m.mode = viewList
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
	case "esc", "b":
		m.mode = viewList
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
		return m.list.view(m.subnet, m.scanning, m.errors)
	case viewTopology:
		return m.topology.view(m.subnet, m.scanning, m.errors)
	case viewDetail:
		return m.detail.view()
	}
	return ""
}
