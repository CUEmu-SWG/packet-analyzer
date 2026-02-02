package tui

import (
	"fmt"
	"strings"

	"1sudo/packet-analyzer/internal/session"
)

// SessionPanel manages the session display.
type SessionPanel struct {
	sessions    []*session.Session
	selectedIdx int
	height      int
	scrollIdx   int
}

// NewSessionPanel creates a new session panel.
func NewSessionPanel() *SessionPanel {
	return &SessionPanel{}
}

// SetSessions updates the session list.
func (sp *SessionPanel) SetSessions(sessions []*session.Session) {
	sp.sessions = sessions
	if sp.selectedIdx >= len(sessions) {
		sp.selectedIdx = len(sessions) - 1
		if sp.selectedIdx < 0 {
			sp.selectedIdx = 0
		}
	}
}

// SetHeight sets the visible height.
func (sp *SessionPanel) SetHeight(height int) {
	sp.height = height
	sp.ensureVisible()
}

// MoveUp moves selection up.
func (sp *SessionPanel) MoveUp() {
	if sp.selectedIdx > 0 {
		sp.selectedIdx--
		sp.ensureVisible()
	}
}

// MoveDown moves selection down.
func (sp *SessionPanel) MoveDown() {
	if sp.selectedIdx < len(sp.sessions)-1 {
		sp.selectedIdx++
		sp.ensureVisible()
	}
}

// ensureVisible ensures the selected item is visible.
func (sp *SessionPanel) ensureVisible() {
	if sp.height <= 0 {
		return
	}

	if sp.selectedIdx < sp.scrollIdx {
		sp.scrollIdx = sp.selectedIdx
	}

	if sp.selectedIdx >= sp.scrollIdx+sp.height {
		sp.scrollIdx = sp.selectedIdx - sp.height + 1
	}

	if sp.scrollIdx < 0 {
		sp.scrollIdx = 0
	}
}

// Selected returns the currently selected session.
func (sp *SessionPanel) Selected() *session.Session {
	if sp.selectedIdx < 0 || sp.selectedIdx >= len(sp.sessions) {
		return nil
	}
	return sp.sessions[sp.selectedIdx]
}

// Count returns the number of sessions.
func (sp *SessionPanel) Count() int {
	return len(sp.sessions)
}

// Render renders the session panel.
func (sp *SessionPanel) Render(width int) string {
	if len(sp.sessions) == 0 {
		return SessionInactiveStyle.Render("No active sessions")
	}

	var lines []string
	endIdx := sp.scrollIdx + sp.height
	if endIdx > len(sp.sessions) {
		endIdx = len(sp.sessions)
	}

	for i := sp.scrollIdx; i < endIdx; i++ {
		sess := sp.sessions[i]
		lines = append(lines, sp.renderSession(sess, width, i == sp.selectedIdx)...)
	}

	return strings.Join(lines, "\n")
}

// renderSession renders a single session entry.
func (sp *SessionPanel) renderSession(sess *session.Session, width int, selected bool) []string {
	stats := sess.GetStats()

	var lines []string

	// Session header with connection info
	header := fmt.Sprintf("[%d] %s:%d",
		sp.sessionIndex(sess)+1,
		sess.Key.ClientIP,
		sess.Key.ClientPort,
	)

	if stats.Established {
		header = SessionActiveStyle.Render(header)
	} else {
		header = SessionInactiveStyle.Render(header)
	}

	if selected {
		header = SessionSelectedStyle.Render(PadRight(header, width))
	}
	lines = append(lines, header)

	// Session details
	if stats.Established {
		seedLine := fmt.Sprintf("  Seed: %08X", stats.CRCSeed)
		lines = append(lines, SessionInactiveStyle.Render(seedLine))
	}

	statsLine := fmt.Sprintf("  In: %d  Out: %d",
		stats.PacketsIn,
		stats.PacketsOut,
	)
	lines = append(lines, SessionInactiveStyle.Render(statsLine))

	bytesLine := fmt.Sprintf("  %s / %s",
		FormatBytes(stats.BytesIn),
		FormatBytes(stats.BytesOut),
	)
	lines = append(lines, SessionInactiveStyle.Render(bytesLine))

	return lines
}

// sessionIndex returns the index of a session in the list.
func (sp *SessionPanel) sessionIndex(sess *session.Session) int {
	for i, s := range sp.sessions {
		if s == sess {
			return i
		}
	}
	return 0
}
