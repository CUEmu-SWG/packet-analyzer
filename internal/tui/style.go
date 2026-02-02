package tui

import (
	"github.com/charmbracelet/lipgloss"
)

// Colors
var (
	ColorPrimary    = lipgloss.Color("#7D56F4")
	ColorSecondary  = lipgloss.Color("#5A5A5A")
	ColorAccent     = lipgloss.Color("#00D9FF")
	ColorSuccess    = lipgloss.Color("#00FF9F")
	ColorWarning    = lipgloss.Color("#FFD93D")
	ColorError      = lipgloss.Color("#FF6B6B")
	ColorInbound    = lipgloss.Color("#00D9FF")
	ColorOutbound   = lipgloss.Color("#FFD93D")
	ColorMuted      = lipgloss.Color("#666666")
	ColorHighlight  = lipgloss.Color("#FFFFFF")
	ColorBackground = lipgloss.Color("#1A1A2E")
	ColorBorder     = lipgloss.Color("#3D3D5C")
)

// Styles
var (
	// Base styles
	BaseStyle = lipgloss.NewStyle().
			Background(ColorBackground)

	// Title bar
	TitleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorPrimary).
			Padding(0, 1)

	StatusStyle = lipgloss.NewStyle().
			Foreground(ColorSuccess).
			Padding(0, 1)

	// Borders
	BorderStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(ColorBorder)

	// Panel titles
	PanelTitleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(ColorAccent).
			Padding(0, 1)

	// Session panel
	SessionActiveStyle = lipgloss.NewStyle().
				Foreground(ColorSuccess).
				Bold(true)

	SessionInactiveStyle = lipgloss.NewStyle().
				Foreground(ColorMuted)

	SessionSelectedStyle = lipgloss.NewStyle().
				Background(ColorPrimary).
				Foreground(ColorHighlight)

	// Packet list
	PacketInboundStyle = lipgloss.NewStyle().
				Foreground(ColorInbound)

	PacketOutboundStyle = lipgloss.NewStyle().
				Foreground(ColorOutbound)

	PacketTimestampStyle = lipgloss.NewStyle().
				Foreground(ColorMuted)

	PacketSelectedStyle = lipgloss.NewStyle().
				Background(ColorPrimary).
				Foreground(ColorHighlight)

	PacketSequenceStyle = lipgloss.NewStyle().
				Foreground(ColorSecondary)

	// Detail panel
	DetailLabelStyle = lipgloss.NewStyle().
				Foreground(ColorAccent).
				Bold(true)

	DetailValueStyle = lipgloss.NewStyle().
				Foreground(ColorHighlight)

	HexDumpStyle = lipgloss.NewStyle().
			Foreground(ColorMuted)

	// Filter input
	FilterPromptStyle = lipgloss.NewStyle().
				Foreground(ColorPrimary)

	FilterInputStyle = lipgloss.NewStyle().
				Foreground(ColorHighlight)

	// Help bar
	HelpKeyStyle = lipgloss.NewStyle().
			Foreground(ColorPrimary).
			Bold(true)

	HelpDescStyle = lipgloss.NewStyle().
			Foreground(ColorMuted)

	// Status indicators
	LiveIndicatorStyle = lipgloss.NewStyle().
				Foreground(ColorSuccess).
				Bold(true)

	PausedIndicatorStyle = lipgloss.NewStyle().
				Foreground(ColorWarning).
				Bold(true)

	// Error messages
	ErrorStyle = lipgloss.NewStyle().
			Foreground(ColorError).
			Bold(true)
)

// Packet type colors
func PacketTypeColor(opcodeName string) lipgloss.Color {
	switch opcodeName {
	case "SessionRequest", "SessionResponse":
		return ColorSuccess
	case "Disconnect":
		return ColorError
	case "Ping", "Acknowledge", "OutOfOrder":
		return ColorMuted
	case "DataChannel", "Fragmented", "MultiPacket":
		return ColorAccent
	default:
		return ColorHighlight
	}
}

// PacketNameStyle returns a style for the packet name based on type.
func PacketNameStyle(opcodeName string) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(PacketTypeColor(opcodeName))
}

// ObjectControllerColor returns a color for object controller types.
func ObjectControllerColor(ocType string) lipgloss.Color {
	switch {
	case contains(ocType, "Combat"):
		return ColorError
	case contains(ocType, "Data"):
		return ColorAccent
	case contains(ocType, "Chat") || contains(ocType, "Social"):
		return ColorSuccess
	case contains(ocType, "Mission"):
		return ColorWarning
	default:
		return ColorHighlight
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || containsImpl(s, substr))
}

func containsImpl(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// Layout helpers

// RenderBox renders content in a bordered box with title.
func RenderBox(title, content string, width, height int) string {
	titleStr := PanelTitleStyle.Render(title)

	boxStyle := BorderStyle.
		Width(width - 2).
		Height(height - 2)

	return lipgloss.JoinVertical(
		lipgloss.Left,
		titleStr,
		boxStyle.Render(content),
	)
}

// Truncate truncates a string to max length, adding ellipsis if needed.
func Truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

// PadRight pads a string to the specified width.
func PadRight(s string, width int) string {
	if len(s) >= width {
		return s[:width]
	}
	padding := width - len(s)
	for i := 0; i < padding; i++ {
		s += " "
	}
	return s
}

// FormatBytes formats bytes as human readable.
func FormatBytes(bytes uint64) string {
	const unit = 1024
	if bytes < unit {
		return formatUint(bytes) + " B"
	}
	div, exp := uint64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KB", "MB", "GB", "TB"}
	return formatFloat(float64(bytes)/float64(div)) + " " + units[exp]
}

func formatUint(n uint64) string {
	if n == 0 {
		return "0"
	}
	result := ""
	for n > 0 {
		result = string(rune('0'+n%10)) + result
		n /= 10
	}
	return result
}

func formatFloat(f float64) string {
	intPart := int(f)
	fracPart := int((f - float64(intPart)) * 10)
	return formatUint(uint64(intPart)) + "." + string(rune('0'+fracPart))
}
