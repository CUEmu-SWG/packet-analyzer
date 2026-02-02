package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/google/gopacket/pcap"
)

// InterfaceInfo holds information about a network interface.
type InterfaceInfo struct {
	Name        string
	Description string
	Addresses   []string
}

// SelectorModel is a bubbletea model for interface selection.
type SelectorModel struct {
	interfaces  []InterfaceInfo
	cursor      int
	selected    string
	quitting    bool
	width       int
	height      int
}

// NewSelectorModel creates a new interface selector model.
func NewSelectorModel(interfaces []pcap.Interface) SelectorModel {
	infos := make([]InterfaceInfo, 0, len(interfaces))
	for _, iface := range interfaces {
		info := InterfaceInfo{
			Name:        iface.Name,
			Description: iface.Description,
		}
		for _, addr := range iface.Addresses {
			info.Addresses = append(info.Addresses, addr.IP.String())
		}
		infos = append(infos, info)
	}

	return SelectorModel{
		interfaces: infos,
		cursor:     0,
	}
}

// Init initializes the selector model.
func (m SelectorModel) Init() tea.Cmd {
	return nil
}

// Update handles messages for the selector.
func (m SelectorModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "q", "esc":
			m.quitting = true
			return m, tea.Quit

		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}

		case "down", "j":
			if m.cursor < len(m.interfaces)-1 {
				m.cursor++
			}

		case "enter", " ":
			if len(m.interfaces) > 0 {
				m.selected = m.interfaces[m.cursor].Name
			}
			return m, tea.Quit

		case "home", "g":
			m.cursor = 0

		case "end", "G":
			m.cursor = len(m.interfaces) - 1
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
	}

	return m, nil
}

// View renders the selector.
func (m SelectorModel) View() string {
	if m.quitting {
		return ""
	}

	var b strings.Builder

	// Title
	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#7D56F4")).
		MarginBottom(1)

	b.WriteString(titleStyle.Render("SWG Packet Analyzer - Select Network Interface"))
	b.WriteString("\n\n")

	if len(m.interfaces) == 0 {
		errorStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#FF6B6B"))
		b.WriteString(errorStyle.Render("No network interfaces found!"))
		b.WriteString("\n\nPress q to quit.")
		return b.String()
	}

	// Interface list
	for i, iface := range m.interfaces {
		cursor := "  "
		style := lipgloss.NewStyle().Foreground(lipgloss.Color("#AAAAAA"))

		if i == m.cursor {
			cursor = "> "
			style = lipgloss.NewStyle().
				Foreground(lipgloss.Color("#FFFFFF")).
				Background(lipgloss.Color("#7D56F4")).
				Bold(true)
		}

		// Format interface line
		line := fmt.Sprintf("%s%-20s", cursor, iface.Name)

		// Add description if available
		if iface.Description != "" {
			line += fmt.Sprintf(" (%s)", truncateStr(iface.Description, 30))
		}

		// Add addresses
		if len(iface.Addresses) > 0 {
			addrs := strings.Join(iface.Addresses, ", ")
			if len(addrs) > 40 {
				addrs = addrs[:37] + "..."
			}
			line += fmt.Sprintf(" [%s]", addrs)
		}

		b.WriteString(style.Render(line))
		b.WriteString("\n")
	}

	// Help
	b.WriteString("\n")
	helpStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#666666"))
	b.WriteString(helpStyle.Render("↑/k up • ↓/j down • enter select • q quit"))

	return b.String()
}

// Selected returns the selected interface name.
func (m SelectorModel) Selected() string {
	return m.selected
}

// Quitting returns true if the user quit without selecting.
func (m SelectorModel) Quitting() bool {
	return m.quitting
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// SelectInterface runs an interactive interface selector and returns the selected interface name.
// Returns empty string if user cancels.
func SelectInterface() (string, error) {
	interfaces, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("failed to list interfaces: %w", err)
	}

	if len(interfaces) == 0 {
		return "", fmt.Errorf("no network interfaces found")
	}

	model := NewSelectorModel(interfaces)
	p := tea.NewProgram(model)

	finalModel, err := p.Run()
	if err != nil {
		return "", err
	}

	m := finalModel.(SelectorModel)
	if m.Quitting() {
		return "", nil
	}

	return m.Selected(), nil
}
