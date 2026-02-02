package session

import (
	"sync"
	"time"

	"1sudo/packet-analyzer/internal/capture"
	"1sudo/packet-analyzer/internal/protocol/soe"
)

// Tracker manages multiple sessions.
type Tracker struct {
	sessions    map[SessionKey]*Session
	serverPorts []uint16
	mu          sync.RWMutex

	// Callbacks for session events
	onSessionCreated    func(*Session)
	onSessionEstablished func(*Session)
}

// NewTracker creates a new session tracker.
func NewTracker(serverPorts []uint16) *Tracker {
	if len(serverPorts) == 0 {
		serverPorts = []uint16{44453, 44463}
	}
	return &Tracker{
		sessions:    make(map[SessionKey]*Session),
		serverPorts: serverPorts,
	}
}

// OnSessionCreated sets a callback for when a new session is created.
func (t *Tracker) OnSessionCreated(fn func(*Session)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.onSessionCreated = fn
}

// OnSessionEstablished sets a callback for when a session is established (CRC seed received).
func (t *Tracker) OnSessionEstablished(fn func(*Session)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.onSessionEstablished = fn
}

// GetOrCreateSession returns an existing session or creates a new one.
func (t *Tracker) GetOrCreateSession(pkt capture.CapturedPacket) *Session {
	key := MakeSessionKey(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, t.serverPorts)

	t.mu.RLock()
	sess, exists := t.sessions[key]
	t.mu.RUnlock()

	if exists {
		return sess
	}

	// Create new session
	t.mu.Lock()
	defer t.mu.Unlock()

	// Double-check after acquiring write lock
	if sess, exists = t.sessions[key]; exists {
		return sess
	}

	sess = NewSession(key)
	t.sessions[key] = sess

	if t.onSessionCreated != nil {
		go t.onSessionCreated(sess)
	}

	return sess
}

// GetSession returns an existing session or nil.
func (t *Tracker) GetSession(key SessionKey) *Session {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.sessions[key]
}

// ProcessPacket processes a captured packet and returns the session and decoded result.
func (t *Tracker) ProcessPacket(pkt capture.CapturedPacket) (*Session, *soe.DecodedPacket, error) {
	sess := t.GetOrCreateSession(pkt)

	// Determine direction for SOE decoder
	var direction soe.Direction
	if pkt.Direction == capture.DirectionInbound {
		direction = soe.DirectionServerToClient
		sess.RecordInbound(len(pkt.Data))
	} else {
		direction = soe.DirectionClientToServer
		sess.RecordOutbound(len(pkt.Data))
	}

	// Decode the packet
	decoder := soe.NewDecoder()
	decoded, err := decoder.DecodePacket(pkt.Data, sess.SOESession, direction)
	if err != nil {
		return sess, nil, err
	}

	// Handle session establishment
	if decoded.Opcode == soe.OpcodeSessionResponse && !sess.IsEstablished() {
		// Extract CRC seed from session response
		_, crcSeed, err := soe.ParseSessionResponse(pkt.Data)
		if err == nil {
			wasEstablished := sess.IsEstablished()
			sess.SetCRCSeed(crcSeed)
			if !wasEstablished && t.onSessionEstablished != nil {
				go t.onSessionEstablished(sess)
			}
		}
	} else if decoded.Opcode == soe.OpcodeSessionRequest {
		// Extract connection ID from session request
		connID, err := soe.ParseSessionRequest(pkt.Data)
		if err == nil {
			sess.SetConnectionID(connID)
		}
	}

	return sess, decoded, nil
}

// GetAllSessions returns a copy of all tracked sessions.
func (t *Tracker) GetAllSessions() []*Session {
	t.mu.RLock()
	defer t.mu.RUnlock()

	sessions := make([]*Session, 0, len(t.sessions))
	for _, sess := range t.sessions {
		sessions = append(sessions, sess)
	}
	return sessions
}

// GetActiveSessions returns sessions that have been active within the given duration.
func (t *Tracker) GetActiveSessions(within time.Duration) []*Session {
	t.mu.RLock()
	defer t.mu.RUnlock()

	cutoff := time.Now().Add(-within)
	sessions := make([]*Session, 0)
	for _, sess := range t.sessions {
		if sess.LastActivity.After(cutoff) {
			sessions = append(sessions, sess)
		}
	}
	return sessions
}

// GetEstablishedSessions returns only established sessions.
func (t *Tracker) GetEstablishedSessions() []*Session {
	t.mu.RLock()
	defer t.mu.RUnlock()

	sessions := make([]*Session, 0)
	for _, sess := range t.sessions {
		if sess.IsEstablished() {
			sessions = append(sessions, sess)
		}
	}
	return sessions
}

// SessionCount returns the number of tracked sessions.
func (t *Tracker) SessionCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.sessions)
}

// RemoveSession removes a session from tracking.
func (t *Tracker) RemoveSession(key SessionKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.sessions, key)
}

// CleanupInactiveSessions removes sessions that have been inactive for the given duration.
func (t *Tracker) CleanupInactiveSessions(inactiveFor time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()

	cutoff := time.Now().Add(-inactiveFor)
	removed := 0
	for key, sess := range t.sessions {
		if sess.LastActivity.Before(cutoff) {
			delete(t.sessions, key)
			removed++
		}
	}
	return removed
}

// Clear removes all sessions.
func (t *Tracker) Clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sessions = make(map[SessionKey]*Session)
}
