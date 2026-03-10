package tui

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/xrspace/waterwave/internal/device"
	"github.com/xrspace/waterwave/internal/engine"
)

type viewMode int

const (
	viewList viewMode = iota
	viewTopology
	viewDetail
	viewSwitch
)

// DeviceMsg is sent when a new device is discovered during scanning.
type DeviceMsg struct{ Device device.Device }

// ScanDoneMsg is sent when the scan completes.
type ScanDoneMsg struct{}

// ScanErrorMsg is sent when a plugin reports a non-fatal error.
type ScanErrorMsg struct{ Error engine.ScanError }

// PluginEventMsg is sent when a plugin changes state (start/done).
type PluginEventMsg struct{ Event engine.PluginEvent }

// TickMsg is sent every 100ms to update the elapsed timer.
type TickMsg time.Time

// ScanFunc starts a new scan and returns a device channel, error channel, and plugin event channel.
type ScanFunc func() (<-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent)

// SwitchFunc reconfigures the scan target (interface + subnet) and starts a new scan.
// It returns the new subnet label, device channel, error channel, and plugin event channel.
// If the switch fails (e.g. bad interface name), it returns an error.
type SwitchFunc func(iface, subnet string) (string, <-chan device.Device, <-chan engine.ScanError, <-chan engine.PluginEvent, error)

// DetectFunc re-runs all detectors on a single device and returns the enriched device.
// It is called synchronously (blocking) from a tea.Cmd goroutine.
type DetectFunc func(d device.Device) device.Device

// DetectResultMsg is sent when re-detection on a single device completes.
type DetectResultMsg struct{ Device device.Device }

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
	eventCh  <-chan engine.PluginEvent  // nil when not scanning async
	scanFn   ScanFunc                   // nil if rescan not supported
	switchFn SwitchFunc                 // nil if switch not supported
	detectFn DetectFunc                 // nil if re-detect not supported
	detecting bool                      // true while a single-device re-detect is running
	detectIP string                     // IP of device being re-detected
	errors   []engine.ScanError         // accumulated scan errors
	spinner  spinner.Model
	scanStart    time.Time              // when current scan started
	scanElapsed  time.Duration         // final elapsed time after scan completes
	plugins      map[string]string     // plugin name → phase ("start"/"done")
	switchView   switchModel           // interface/subnet picker
}

// New creates a new TUI model. If deviceCh is non-nil, devices stream in
// asynchronously and a spinner is shown. If nil, devices is used directly.
// scanFn is called when the user presses 'r' to rescan.
// switchFn is called when the user switches interface/subnet (may be nil).
func New(subnet string, devices []device.Device, deviceCh <-chan device.Device, errorCh <-chan engine.ScanError, eventCh <-chan engine.PluginEvent, scanFn ScanFunc, switchFn SwitchFunc, detectFn DetectFunc) Model {
	scanning := deviceCh != nil
	if !scanning {
		sortDevices(devices)
	}
	s := spinner.New()
	s.Spinner = spinner.Dot
	var scanStart time.Time
	if scanning {
		scanStart = time.Now()
	}
	return Model{
		mode:      viewList,
		subnet:    subnet,
		list:      newListModel(devices),
		topology:  newTopologyModel(devices),
		scanning:  scanning,
		deviceCh:  deviceCh,
		errorCh:   errorCh,
		eventCh:   eventCh,
		scanFn:    scanFn,
		switchFn:  switchFn,
		detectFn:  detectFn,
		spinner:   s,
		scanStart: scanStart,
		plugins:   make(map[string]string),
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

// waitForEvent returns a command that reads the next plugin event from the channel.
func waitForEvent(ch <-chan engine.PluginEvent) tea.Cmd {
	if ch == nil {
		return nil
	}
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return nil
		}
		return PluginEventMsg{Event: ev}
	}
}

// tickCmd sends a tick every 100ms for the elapsed timer.
func tickCmd() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg {
		return TickMsg(t)
	})
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	if m.deviceCh != nil {
		return tea.Batch(
			m.spinner.Tick,
			tickCmd(),
			waitForDevice(m.deviceCh),
			waitForError(m.errorCh),
			waitForEvent(m.eventCh),
		)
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
	m.plugins = make(map[string]string)
	m.scanning = true
	m.scanStart = time.Now()
	m.scanElapsed = 0
	m.deviceCh, m.errorCh, m.eventCh = m.scanFn()
	return tea.Batch(
		m.spinner.Tick,
		tickCmd(),
		waitForDevice(m.deviceCh),
		waitForError(m.errorCh),
		waitForEvent(m.eventCh),
	)
}

// startMergeRescan starts a new scan while keeping existing devices.
func (m *Model) startMergeRescan() tea.Cmd {
	if m.scanFn == nil || m.scanning {
		return nil
	}
	m.errors = nil
	m.plugins = make(map[string]string)
	m.scanning = true
	m.scanStart = time.Now()
	m.scanElapsed = 0
	m.deviceCh, m.errorCh, m.eventCh = m.scanFn()
	return tea.Batch(
		m.spinner.Tick,
		tickCmd(),
		waitForDevice(m.deviceCh),
		waitForError(m.errorCh),
		waitForEvent(m.eventCh),
	)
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

	case spinner.TickMsg:
		if m.scanning || m.detecting {
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}
		return m, nil

	case TickMsg:
		if m.scanning {
			return m, tickCmd()
		}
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

	case PluginEventMsg:
		m.plugins[msg.Event.Plugin] = msg.Event.Phase
		return m, waitForEvent(m.eventCh)

	case ScanDoneMsg:
		m.scanning = false
		m.scanElapsed = time.Since(m.scanStart).Truncate(100 * time.Millisecond)
		m.deviceCh = nil
		m.errorCh = nil
		m.eventCh = nil
		return m, nil

	case DetectResultMsg:
		m.detecting = false
		m.detectIP = ""
		m.list.devices = appendAndSort(m.list.devices, msg.Device)
		m.topology.devices = m.list.devices
		// Refresh detail view if we're looking at this device.
		if m.mode == viewDetail && m.detail.device.IP.Equal(msg.Device.IP) {
			m.detail = newDetailModel(msg.Device)
		}
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "r":
			if cmd := m.startRescan(); cmd != nil {
				return m, cmd
			}
		case "R":
			if cmd := m.startMergeRescan(); cmd != nil {
				return m, cmd
			}
		case "d":
			if m.detectFn != nil && !m.detecting {
				var dev *device.Device
				if m.mode == viewDetail {
					dev = &m.detail.device
				} else {
					dev = m.selectedDevice()
				}
				if dev != nil {
					m.detecting = true
					m.detectIP = dev.IP.String()
					d := *dev
					return m, tea.Batch(m.spinner.Tick, func() tea.Msg {
						result := m.detectFn(d)
						return DetectResultMsg{Device: result}
					})
				}
			}
		case "i":
			if m.switchFn != nil && !m.scanning && m.mode != viewSwitch {
				m.switchView = newSwitchModel()
				m.prevMode = m.mode
				m.mode = viewSwitch
				return m, nil
			}
		}

		switch m.mode {
		case viewList:
			return m.updateList(msg)
		case viewTopology:
			return m.updateTopology(msg)
		case viewDetail:
			return m.updateDetail(msg)
		case viewSwitch:
			return m.updateSwitch(msg)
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

func (m Model) updateSwitch(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	sv := &m.switchView

	if sv.editSubnet {
		switch msg.Type {
		case tea.KeyEsc:
			sv.editSubnet = false
			sv.subnetInput.Blur()
			return m, nil
		case tea.KeyTab:
			sv.editSubnet = false
			sv.subnetInput.Blur()
			return m, nil
		case tea.KeyEnter:
			return m.confirmSwitch()
		default:
			var cmd tea.Cmd
			sv.subnetInput, cmd = sv.subnetInput.Update(msg)
			return m, cmd
		}
	}

	switch msg.String() {
	case "esc", "b":
		m.mode = m.prevMode
	case "up", "k":
		if sv.cursor > 0 {
			sv.cursor--
		}
	case "down", "j":
		if sv.cursor < len(sv.items)-1 {
			sv.cursor++
		}
	case "tab":
		sv.editSubnet = true
		sv.subnetInput.Focus()
		return m, sv.subnetInput.Cursor.BlinkCmd()
	case "enter":
		return m.confirmSwitch()
	}
	return m, nil
}

func (m Model) confirmSwitch() (tea.Model, tea.Cmd) {
	if m.switchFn == nil {
		return m, nil
	}
	iface := m.switchView.selectedIface()
	subnet := m.switchView.selectedSubnet()
	if subnet == "" {
		return m, nil
	}

	newSubnet, devCh, errCh, evCh, err := m.switchFn(iface, subnet)
	if err != nil {
		m.errors = append(m.errors, engine.ScanError{Plugin: "switch", Message: err.Error()})
		m.mode = m.prevMode
		return m, nil
	}

	m.subnet = newSubnet
	m.list.devices = nil
	m.list.cursor = 0
	m.topology.devices = nil
	m.topology.cursor = 0
	m.errors = nil
	m.plugins = make(map[string]string)
	m.scanning = true
	m.scanStart = time.Now()
	m.scanElapsed = 0
	m.deviceCh = devCh
	m.errorCh = errCh
	m.eventCh = evCh
	m.mode = viewList

	return m, tea.Batch(
		m.spinner.Tick,
		tickCmd(),
		waitForDevice(m.deviceCh),
		waitForError(m.errorCh),
		waitForEvent(m.eventCh),
	)
}

// fmtElapsed formats a duration as "x.ys" (e.g. "3.2s").
func fmtElapsed(d time.Duration) string {
	return fmt.Sprintf("%.1fs", d.Seconds())
}

// scanStatus returns the formatted scanning status line.
func (m Model) scanStatus() string {
	n := len(m.list.devices)
	if m.scanning {
		elapsed := time.Since(m.scanStart)
		return fmt.Sprintf("%s Scanning... %d devices (%s)", m.spinner.View(), n, fmtElapsed(elapsed))
	}
	if !m.scanStart.IsZero() {
		return fmt.Sprintf("Scan complete — %d devices (%s)", n, fmtElapsed(m.scanElapsed))
	}
	return fmt.Sprintf("Found %d devices", n)
}

// detectStatus returns the formatted detecting status line, or "" if not detecting.
func (m Model) detectStatus() string {
	if !m.detecting {
		return ""
	}
	return styleDim.Render(fmt.Sprintf("  %s Detecting %s...", m.spinner.View(), m.detectIP))
}

// pluginStatus returns the formatted plugin progress bar.
func (m Model) pluginStatus() string {
	if len(m.plugins) == 0 {
		return ""
	}
	var parts []string
	for name, phase := range m.plugins {
		icon := "⠋"
		if phase == "done" {
			icon = "✓"
		}
		parts = append(parts, fmt.Sprintf("%s %s", name, icon))
	}
	sort.Strings(parts)
	return styleDim.Render("  Plugins: " + strings.Join(parts, "  "))
}

// View implements tea.Model.
func (m Model) View() string {
	detectStr := m.detectStatus()
	switch m.mode {
	case viewList:
		return m.list.view(m.subnet, m.scanStatus(), m.pluginStatus(), detectStr, m.errors)
	case viewTopology:
		return m.topology.view(m.subnet, m.scanStatus(), m.pluginStatus(), detectStr, m.errors)
	case viewDetail:
		return m.detail.view(detectStr)
	case viewSwitch:
		return m.switchView.view()
	}
	return ""
}
