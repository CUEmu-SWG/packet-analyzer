package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"1sudo/packet-analyzer/internal/capture"
	"1sudo/packet-analyzer/internal/decoder"
)

// PacketList manages a list of packets for display.
type PacketList struct {
	packets     []*decoder.GamePacket
	maxPackets  int
	selectedIdx int
	scrollIdx   int
	height      int
	filter      string
	filtered    []*decoder.GamePacket
}

// NewPacketList creates a new packet list.
func NewPacketList(maxPackets int) *PacketList {
	return &PacketList{
		packets:    make([]*decoder.GamePacket, 0, maxPackets),
		maxPackets: maxPackets,
	}
}

// Add adds a packet to the list.
func (pl *PacketList) Add(pkt *decoder.GamePacket) {
	pl.packets = append(pl.packets, pkt)

	// Trim if over max
	if len(pl.packets) > pl.maxPackets {
		pl.packets = pl.packets[len(pl.packets)-pl.maxPackets:]
	}

	// Update filtered list
	pl.applyFilter()

	// Auto-scroll to bottom if we were at bottom
	if pl.selectedIdx >= len(pl.filtered)-2 {
		pl.selectedIdx = len(pl.filtered) - 1
		pl.ensureVisible()
	}
}

// SetHeight sets the visible height.
func (pl *PacketList) SetHeight(height int) {
	pl.height = height
	pl.ensureVisible()
}

// SetFilter sets the filter string.
func (pl *PacketList) SetFilter(filter string) {
	pl.filter = strings.ToLower(filter)
	pl.applyFilter()
	if pl.selectedIdx >= len(pl.filtered) {
		pl.selectedIdx = len(pl.filtered) - 1
		if pl.selectedIdx < 0 {
			pl.selectedIdx = 0
		}
	}
	pl.ensureVisible()
}

// applyFilter updates the filtered list.
func (pl *PacketList) applyFilter() {
	if pl.filter == "" {
		pl.filtered = pl.packets
		return
	}

	pl.filtered = make([]*decoder.GamePacket, 0)
	for _, pkt := range pl.packets {
		if pl.matchesFilter(pkt) {
			pl.filtered = append(pl.filtered, pkt)
		}
	}
}

// matchesFilter checks if a packet matches the current filter.
func (pl *PacketList) matchesFilter(pkt *decoder.GamePacket) bool {
	filter := pl.filter

	// Check SOE opcode name
	if strings.Contains(strings.ToLower(pkt.SOEName), filter) {
		return true
	}

	// Check game opcode name
	if strings.Contains(strings.ToLower(pkt.OpcodeName), filter) {
		return true
	}

	// Check object controller type
	if pkt.IsObjectController && strings.Contains(strings.ToLower(pkt.OCMTypeName), filter) {
		return true
	}

	// Check direction
	if filter == "in" && pkt.Direction == capture.DirectionInbound {
		return true
	}
	if filter == "out" && pkt.Direction == capture.DirectionOutbound {
		return true
	}

	return false
}

// MoveUp moves selection up.
func (pl *PacketList) MoveUp() {
	if pl.selectedIdx > 0 {
		pl.selectedIdx--
		pl.ensureVisible()
	}
}

// MoveDown moves selection down.
func (pl *PacketList) MoveDown() {
	if pl.selectedIdx < len(pl.filtered)-1 {
		pl.selectedIdx++
		pl.ensureVisible()
	}
}

// PageUp moves selection up by page.
func (pl *PacketList) PageUp() {
	pl.selectedIdx -= pl.height - 1
	if pl.selectedIdx < 0 {
		pl.selectedIdx = 0
	}
	pl.ensureVisible()
}

// PageDown moves selection down by page.
func (pl *PacketList) PageDown() {
	pl.selectedIdx += pl.height - 1
	if pl.selectedIdx >= len(pl.filtered) {
		pl.selectedIdx = len(pl.filtered) - 1
	}
	if pl.selectedIdx < 0 {
		pl.selectedIdx = 0
	}
	pl.ensureVisible()
}

// GoToTop moves to the first packet.
func (pl *PacketList) GoToTop() {
	pl.selectedIdx = 0
	pl.ensureVisible()
}

// GoToBottom moves to the last packet.
func (pl *PacketList) GoToBottom() {
	pl.selectedIdx = len(pl.filtered) - 1
	if pl.selectedIdx < 0 {
		pl.selectedIdx = 0
	}
	pl.ensureVisible()
}

// ensureVisible ensures the selected item is visible.
func (pl *PacketList) ensureVisible() {
	if pl.height <= 0 {
		return
	}

	// Scroll up if needed
	if pl.selectedIdx < pl.scrollIdx {
		pl.scrollIdx = pl.selectedIdx
	}

	// Scroll down if needed
	if pl.selectedIdx >= pl.scrollIdx+pl.height {
		pl.scrollIdx = pl.selectedIdx - pl.height + 1
	}

	// Bounds check
	if pl.scrollIdx < 0 {
		pl.scrollIdx = 0
	}
}

// Selected returns the currently selected packet.
func (pl *PacketList) Selected() *decoder.GamePacket {
	if pl.selectedIdx < 0 || pl.selectedIdx >= len(pl.filtered) {
		return nil
	}
	return pl.filtered[pl.selectedIdx]
}

// Count returns the number of packets (filtered).
func (pl *PacketList) Count() int {
	return len(pl.filtered)
}

// TotalCount returns the total number of packets (unfiltered).
func (pl *PacketList) TotalCount() int {
	return len(pl.packets)
}

// Clear clears all packets.
func (pl *PacketList) Clear() {
	pl.packets = pl.packets[:0]
	pl.filtered = pl.filtered[:0]
	pl.selectedIdx = 0
	pl.scrollIdx = 0
}

// Render renders the packet list.
func (pl *PacketList) Render(width int) string {
	if len(pl.filtered) == 0 {
		return PacketTimestampStyle.Render("No packets captured")
	}

	var lines []string
	endIdx := pl.scrollIdx + pl.height
	if endIdx > len(pl.filtered) {
		endIdx = len(pl.filtered)
	}

	for i := pl.scrollIdx; i < endIdx; i++ {
		pkt := pl.filtered[i]
		line := pl.renderPacketLine(pkt, width, i == pl.selectedIdx)
		lines = append(lines, line)
	}

	return strings.Join(lines, "\n")
}

// renderPacketLine renders a single packet line.
func (pl *PacketList) renderPacketLine(pkt *decoder.GamePacket, width int, selected bool) string {
	// Format: "HH:MM:SS.mmm → PacketName (Seq)"
	timestamp := decoder.FormatTimestamp(pkt.Timestamp)

	// Direction arrow
	var arrow string
	var dirStyle lipgloss.Style
	if pkt.Direction == capture.DirectionInbound {
		arrow = "←"
		dirStyle = PacketInboundStyle
	} else {
		arrow = "→"
		dirStyle = PacketOutboundStyle
	}

	// Packet name
	name := pkt.Summary()
	if pkt.IsObjectController {
		name = pkt.OCMTypeName
	}

	// Sequence (if applicable)
	seqStr := ""
	if pkt.Sequence > 0 {
		seqStr = fmt.Sprintf(" [%04X]", pkt.Sequence)
	}

	// Build line
	line := fmt.Sprintf("%s %s %s%s",
		PacketTimestampStyle.Render(timestamp),
		dirStyle.Render(arrow),
		PacketNameStyle(pkt.SOEName).Render(name),
		PacketSequenceStyle.Render(seqStr),
	)

	// Truncate if needed
	if len(line) > width {
		line = line[:width]
	}

	// Apply selection style
	if selected {
		line = PacketSelectedStyle.Render(PadRight(line, width))
	}

	return line
}
