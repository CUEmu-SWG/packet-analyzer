package tui

import (
	"fmt"
	"strings"

	"1sudo/packet-analyzer/internal/capture"
	"1sudo/packet-analyzer/internal/decoder"
)

// DetailPanel displays detailed information about a packet.
type DetailPanel struct {
	packet   *decoder.GamePacket
	scrollY  int
	height   int
	maxLines int
}

// NewDetailPanel creates a new detail panel.
func NewDetailPanel() *DetailPanel {
	return &DetailPanel{}
}

// SetPacket sets the packet to display.
func (dp *DetailPanel) SetPacket(pkt *decoder.GamePacket) {
	dp.packet = pkt
	dp.scrollY = 0
}

// SetHeight sets the visible height.
func (dp *DetailPanel) SetHeight(height int) {
	dp.height = height
}

// ScrollUp scrolls up.
func (dp *DetailPanel) ScrollUp() {
	if dp.scrollY > 0 {
		dp.scrollY--
	}
}

// ScrollDown scrolls down.
func (dp *DetailPanel) ScrollDown() {
	if dp.scrollY < dp.maxLines-dp.height {
		dp.scrollY++
	}
	if dp.scrollY < 0 {
		dp.scrollY = 0
	}
}

// Render renders the detail panel.
func (dp *DetailPanel) Render(width int) string {
	if dp.packet == nil {
		return DetailValueStyle.Render("Select a packet to view details")
	}

	pkt := dp.packet
	var lines []string

	// Header
	header := fmt.Sprintf("%s %s",
		pkt.DirectionArrow(),
		pkt.Summary(),
	)
	if pkt.Direction == capture.DirectionInbound {
		header = PacketInboundStyle.Render(header)
	} else {
		header = PacketOutboundStyle.Render(header)
	}
	lines = append(lines, header)
	lines = append(lines, "")

	// SOE Layer
	lines = append(lines, DetailLabelStyle.Render("SOE Layer:"))
	lines = append(lines, fmt.Sprintf("  Opcode: %s (0x%04X)", pkt.SOEName, pkt.SOEOpcode))
	if pkt.Sequence > 0 {
		lines = append(lines, fmt.Sprintf("  Sequence: 0x%04X (%d)", pkt.Sequence, pkt.Sequence))
	}
	lines = append(lines, fmt.Sprintf("  Encrypted: %v", pkt.WasEncrypted))
	lines = append(lines, fmt.Sprintf("  Compressed: %v", pkt.WasCompressed))
	lines = append(lines, fmt.Sprintf("  CRC Valid: %v", pkt.CRCValid))

	if pkt.IsFragment {
		lines = append(lines, fmt.Sprintf("  Fragment: %v (First: %v, Total: %d)",
			pkt.IsFragment, pkt.IsFirstFrag, pkt.FragTotal))
	}
	lines = append(lines, "")

	// Game Layer
	if pkt.GameOpcode != 0 {
		lines = append(lines, DetailLabelStyle.Render("Game Layer:"))
		lines = append(lines, fmt.Sprintf("  Prefix: 0x%04X", pkt.Prefix))
		lines = append(lines, fmt.Sprintf("  Opcode: %s (0x%08X)", pkt.OpcodeName, pkt.GameOpcode))

		// ObjectController details
		if pkt.IsObjectController {
			lines = append(lines, "")
			lines = append(lines, DetailLabelStyle.Render("ObjectController:"))
			lines = append(lines, fmt.Sprintf("  Type: %s (0x%08X)", pkt.OCMTypeName, pkt.OCMHeader2))
			lines = append(lines, fmt.Sprintf("  Priority: 0x%08X", pkt.OCMHeader1))
			lines = append(lines, fmt.Sprintf("  ObjectID: 0x%016X", pkt.ObjectID))
		}
		lines = append(lines, "")
	}

	// Session info
	if pkt.Session != nil {
		stats := pkt.Session.GetStats()
		lines = append(lines, DetailLabelStyle.Render("Session:"))
		lines = append(lines, fmt.Sprintf("  Endpoint: %s", pkt.Session.Key.String()))
		if stats.Established {
			lines = append(lines, fmt.Sprintf("  CRC Seed: 0x%08X", stats.CRCSeed))
			lines = append(lines, fmt.Sprintf("  Connection ID: 0x%08X", stats.ConnectionID))
		}
		lines = append(lines, "")
	}

	// Hex dump
	lines = append(lines, DetailLabelStyle.Render("Raw Data:"))
	hexLines := dp.formatHexDump(pkt.RawData, width-2)
	lines = append(lines, hexLines...)

	// Store max lines for scrolling
	dp.maxLines = len(lines)

	// Apply scroll
	if dp.scrollY > 0 {
		if dp.scrollY >= len(lines) {
			lines = []string{}
		} else {
			lines = lines[dp.scrollY:]
		}
	}

	// Limit to height
	if len(lines) > dp.height {
		lines = lines[:dp.height]
	}

	return strings.Join(lines, "\n")
}

// formatHexDump formats data as a hex dump.
func (dp *DetailPanel) formatHexDump(data []byte, width int) []string {
	if len(data) == 0 {
		return []string{HexDumpStyle.Render("  (empty)")}
	}

	var lines []string
	bytesPerLine := 16

	for offset := 0; offset < len(data); offset += bytesPerLine {
		// Offset
		line := fmt.Sprintf("  %04X: ", offset)

		// Hex bytes
		for i := 0; i < bytesPerLine; i++ {
			if offset+i < len(data) {
				line += fmt.Sprintf("%02X ", data[offset+i])
			} else {
				line += "   "
			}
			if i == 7 {
				line += " "
			}
		}

		// ASCII
		line += " |"
		for i := 0; i < bytesPerLine && offset+i < len(data); i++ {
			b := data[offset+i]
			if b >= 32 && b < 127 {
				line += string(b)
			} else {
				line += "."
			}
		}
		line += "|"

		lines = append(lines, HexDumpStyle.Render(line))
	}

	return lines
}
