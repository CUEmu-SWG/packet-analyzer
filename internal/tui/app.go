package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"1sudo/packet-analyzer/internal/decoder"
	"1sudo/packet-analyzer/internal/session"
)

// FocusedPanel indicates which panel has focus.
type FocusedPanel int

const (
	FocusPackets FocusedPanel = iota
	FocusSessions
	FocusDetail
	FocusFilter
)

// PacketMsg is sent when a new packet is received.
type PacketMsg struct {
	Packet *decoder.GamePacket
}

// SessionUpdateMsg is sent when sessions should be updated.
type SessionUpdateMsg struct {
	Sessions []*session.Session
}

// Model is the main TUI model.
type Model struct {
	// Dimensions
	width  int
	height int

	// Panels
	packetList   *PacketList
	sessionPanel *SessionPanel
	detailPanel  *DetailPanel
	filterInput  textinput.Model

	// State
	focused     FocusedPanel
	paused      bool
	capturing   bool
	filterMode  bool
	err         error

	// Packet channel for receiving packets
	packetChan <-chan *decoder.GamePacket

	// Session tracker for updates
	tracker *session.Tracker
}

// NewModel creates a new TUI model.
func NewModel(packetChan <-chan *decoder.GamePacket, tracker *session.Tracker) Model {
	ti := textinput.New()
	ti.Placeholder = "Type to filter packets..."
	ti.CharLimit = 50
	ti.Width = 40

	return Model{
		packetList:   NewPacketList(10000),
		sessionPanel: NewSessionPanel(),
		detailPanel:  NewDetailPanel(),
		filterInput:  ti,
		focused:      FocusPackets,
		capturing:    true,
		packetChan:   packetChan,
		tracker:      tracker,
	}
}

// Init initializes the model.
func (m Model) Init() tea.Cmd {
	return tea.Batch(
		waitForPacket(m.packetChan),
		tea.EnterAltScreen,
	)
}

// waitForPacket waits for the next packet from the channel.
func waitForPacket(ch <-chan *decoder.GamePacket) tea.Cmd {
	return func() tea.Msg {
		pkt, ok := <-ch
		if !ok {
			return nil
		}
		return PacketMsg{Packet: pkt}
	}
}

// Update handles messages.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.KeyMsg:
		// Handle global keys
		switch msg.String() {
		case "ctrl+c", "q":
			if !m.filterMode {
				return m, tea.Quit
			}
		}

		// Handle filter mode
		if m.filterMode {
			switch msg.String() {
			case "enter", "esc":
				m.filterMode = false
				m.filterInput.Blur()
				m.packetList.SetFilter(m.filterInput.Value())
				m.focused = FocusPackets
			default:
				var cmd tea.Cmd
				m.filterInput, cmd = m.filterInput.Update(msg)
				cmds = append(cmds, cmd)
				// Live filter as user types
				m.packetList.SetFilter(m.filterInput.Value())
			}
			return m, tea.Batch(cmds...)
		}

		// Handle normal mode keys
		switch msg.String() {
		case "/":
			m.filterMode = true
			m.filterInput.Focus()
			m.focused = FocusFilter
			return m, textinput.Blink

		case "p":
			m.paused = !m.paused

		case "c":
			m.packetList.Clear()

		case "tab":
			m.cycleFocus()

		case "shift+tab":
			m.cycleFocusReverse()

		case "j", "down":
			m.handleDown()

		case "k", "up":
			m.handleUp()

		case "g":
			if m.focused == FocusPackets {
				m.packetList.GoToTop()
			}

		case "G":
			if m.focused == FocusPackets {
				m.packetList.GoToBottom()
			}

		case "ctrl+d", "pgdown":
			if m.focused == FocusPackets {
				m.packetList.PageDown()
			} else if m.focused == FocusDetail {
				m.detailPanel.ScrollDown()
			}

		case "ctrl+u", "pgup":
			if m.focused == FocusPackets {
				m.packetList.PageUp()
			} else if m.focused == FocusDetail {
				m.detailPanel.ScrollUp()
			}

		case "enter":
			if m.focused == FocusPackets {
				m.detailPanel.SetPacket(m.packetList.Selected())
			}
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.updateLayout()

	case PacketMsg:
		if !m.paused && msg.Packet != nil {
			m.packetList.Add(msg.Packet)
			// Update detail if showing this packet's session
			if m.detailPanel.packet != nil &&
				msg.Packet.Session == m.detailPanel.packet.Session {
				// Keep detail updated
			}
		}
		// Update sessions
		if m.tracker != nil {
			m.sessionPanel.SetSessions(m.tracker.GetAllSessions())
		}
		// Wait for next packet
		cmds = append(cmds, waitForPacket(m.packetChan))

	case SessionUpdateMsg:
		m.sessionPanel.SetSessions(msg.Sessions)
	}

	// Update selected packet in detail
	if m.focused == FocusPackets {
		m.detailPanel.SetPacket(m.packetList.Selected())
	}

	return m, tea.Batch(cmds...)
}

// handleDown handles down arrow/j key.
func (m *Model) handleDown() {
	switch m.focused {
	case FocusPackets:
		m.packetList.MoveDown()
	case FocusSessions:
		m.sessionPanel.MoveDown()
	case FocusDetail:
		m.detailPanel.ScrollDown()
	}
}

// handleUp handles up arrow/k key.
func (m *Model) handleUp() {
	switch m.focused {
	case FocusPackets:
		m.packetList.MoveUp()
	case FocusSessions:
		m.sessionPanel.MoveUp()
	case FocusDetail:
		m.detailPanel.ScrollUp()
	}
}

// cycleFocus cycles focus forward.
func (m *Model) cycleFocus() {
	switch m.focused {
	case FocusPackets:
		m.focused = FocusSessions
	case FocusSessions:
		m.focused = FocusDetail
	case FocusDetail:
		m.focused = FocusPackets
	}
}

// cycleFocusReverse cycles focus backward.
func (m *Model) cycleFocusReverse() {
	switch m.focused {
	case FocusPackets:
		m.focused = FocusDetail
	case FocusSessions:
		m.focused = FocusPackets
	case FocusDetail:
		m.focused = FocusSessions
	}
}

// updateLayout updates panel sizes based on window dimensions.
func (m *Model) updateLayout() {
	// Reserve space for title, help bar, and filter
	contentHeight := m.height - 4

	// Session panel is ~20% width
	sessionWidth := m.width / 5
	if sessionWidth < 25 {
		sessionWidth = 25
	}

	// Packet panel takes remaining width
	packetWidth := m.width - sessionWidth - 3

	// Detail panel is bottom third
	detailHeight := contentHeight / 3
	mainHeight := contentHeight - detailHeight - 1

	m.packetList.SetHeight(mainHeight - 2)
	m.sessionPanel.SetHeight(mainHeight - 2)
	m.detailPanel.SetHeight(detailHeight - 2)

	_ = packetWidth // Used in View
}

// View renders the UI.
func (m Model) View() string {
	if m.width == 0 || m.height == 0 {
		return "Loading..."
	}

	var b strings.Builder

	// Title bar
	title := TitleStyle.Render("SWG Packet Analyzer")

	// Status indicators
	status := ""
	if m.capturing {
		if m.paused {
			status = PausedIndicatorStyle.Render("[PAUSED]")
		} else {
			status = LiveIndicatorStyle.Render("[LIVE]")
		}
	}

	// Packet count
	countStr := fmt.Sprintf(" %d/%d packets",
		m.packetList.Count(),
		m.packetList.TotalCount(),
	)

	titleBar := lipgloss.JoinHorizontal(
		lipgloss.Top,
		title,
		status,
		DetailValueStyle.Render(countStr),
	)
	b.WriteString(titleBar)
	b.WriteString("\n")

	// Calculate dimensions
	sessionWidth := m.width / 5
	if sessionWidth < 25 {
		sessionWidth = 25
	}
	packetWidth := m.width - sessionWidth - 3
	contentHeight := m.height - 4
	detailHeight := contentHeight / 3
	mainHeight := contentHeight - detailHeight - 1

	// Render panels
	sessionContent := m.sessionPanel.Render(sessionWidth - 2)
	sessionBox := m.renderPanel("Sessions", sessionContent, sessionWidth, mainHeight, m.focused == FocusSessions)

	packetContent := m.packetList.Render(packetWidth - 2)
	packetBox := m.renderPanel("Packets", packetContent, packetWidth, mainHeight, m.focused == FocusPackets)

	// Top section (sessions + packets)
	topSection := lipgloss.JoinHorizontal(
		lipgloss.Top,
		sessionBox,
		packetBox,
	)
	b.WriteString(topSection)
	b.WriteString("\n")

	// Detail panel
	detailContent := m.detailPanel.Render(m.width - 4)
	detailBox := m.renderPanel("Detail", detailContent, m.width-2, detailHeight, m.focused == FocusDetail)
	b.WriteString(detailBox)
	b.WriteString("\n")

	// Filter/help bar
	if m.filterMode {
		b.WriteString(FilterPromptStyle.Render("Filter: "))
		b.WriteString(m.filterInput.View())
	} else {
		helpText := m.renderHelp()
		b.WriteString(helpText)
	}

	return b.String()
}

// renderPanel renders a panel with border and title.
func (m Model) renderPanel(title, content string, width, height int, focused bool) string {
	style := BorderStyle.
		Width(width - 2).
		Height(height - 2)

	if focused {
		style = style.BorderForeground(ColorAccent)
	}

	titleStyle := PanelTitleStyle
	if focused {
		titleStyle = titleStyle.Foreground(ColorAccent).Bold(true)
	}

	// Add scroll indicator if there's more content
	titleStr := titleStyle.Render(title)

	return lipgloss.JoinVertical(
		lipgloss.Left,
		titleStr,
		style.Render(content),
	)
}

// renderHelp renders the help bar.
func (m Model) renderHelp() string {
	keys := []struct {
		key  string
		desc string
	}{
		{"q", "quit"},
		{"p", "pause"},
		{"/", "filter"},
		{"c", "clear"},
		{"tab", "focus"},
		{"j/k", "nav"},
		{"enter", "select"},
	}

	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %s",
			HelpKeyStyle.Render(k.key),
			HelpDescStyle.Render(k.desc),
		))
	}

	return strings.Join(parts, "  ")
}

// Run starts the TUI application.
func Run(packetChan <-chan *decoder.GamePacket, tracker *session.Tracker) error {
	m := NewModel(packetChan, tracker)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}
