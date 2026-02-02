package session

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"1sudo/packet-analyzer/internal/protocol/soe"
)

// SessionKey uniquely identifies a session by its endpoints.
type SessionKey struct {
	ClientIP   string
	ClientPort uint16
	ServerIP   string
	ServerPort uint16
}

// String returns a string representation of the session key.
func (k SessionKey) String() string {
	return k.ClientIP + ":" + portStr(k.ClientPort) + " <-> " + k.ServerIP + ":" + portStr(k.ServerPort)
}

func portStr(port uint16) string {
	if port == 0 {
		return "0"
	}
	result := ""
	for port > 0 {
		result = string(rune('0'+port%10)) + result
		port /= 10
	}
	return result
}

// Session represents a tracked network session with its state.
type Session struct {
	// Session identification
	Key          SessionKey
	ConnectionID uint32
	CRCSeed      uint32
	Established  bool

	// Statistics
	PacketsIn   uint64
	PacketsOut  uint64
	BytesIn     uint64
	BytesOut    uint64

	// Timing
	CreatedAt    time.Time
	LastActivity time.Time

	// SOE session for protocol handling
	SOESession *soe.Session

	mu sync.RWMutex
}

// NewSession creates a new session with the given key.
func NewSession(key SessionKey) *Session {
	now := time.Now()
	return &Session{
		Key:          key,
		CreatedAt:    now,
		LastActivity: now,
		SOESession:   soe.NewSession(),
	}
}

// SetCRCSeed sets the CRC seed for this session.
func (s *Session) SetCRCSeed(seed uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.CRCSeed = seed
	s.Established = true
	s.SOESession.SetCRCSeed(seed)
}

// SetConnectionID sets the connection ID for this session.
func (s *Session) SetConnectionID(id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ConnectionID = id
	s.SOESession.SetConnectionID(id)
}

// GetCRCSeed returns the CRC seed.
func (s *Session) GetCRCSeed() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.CRCSeed
}

// IsEstablished returns true if the session is established.
func (s *Session) IsEstablished() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Established
}

// RecordInbound records an inbound packet.
func (s *Session) RecordInbound(size int) {
	atomic.AddUint64(&s.PacketsIn, 1)
	atomic.AddUint64(&s.BytesIn, uint64(size))
	s.mu.Lock()
	s.LastActivity = time.Now()
	s.mu.Unlock()
}

// RecordOutbound records an outbound packet.
func (s *Session) RecordOutbound(size int) {
	atomic.AddUint64(&s.PacketsOut, 1)
	atomic.AddUint64(&s.BytesOut, uint64(size))
	s.mu.Lock()
	s.LastActivity = time.Now()
	s.mu.Unlock()
}

// GetStats returns a copy of session statistics.
func (s *Session) GetStats() SessionStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return SessionStats{
		PacketsIn:    atomic.LoadUint64(&s.PacketsIn),
		PacketsOut:   atomic.LoadUint64(&s.PacketsOut),
		BytesIn:      atomic.LoadUint64(&s.BytesIn),
		BytesOut:     atomic.LoadUint64(&s.BytesOut),
		CreatedAt:    s.CreatedAt,
		LastActivity: s.LastActivity,
		Established:  s.Established,
		ConnectionID: s.ConnectionID,
		CRCSeed:      s.CRCSeed,
	}
}

// SessionStats holds a snapshot of session statistics.
type SessionStats struct {
	PacketsIn    uint64
	PacketsOut   uint64
	BytesIn      uint64
	BytesOut     uint64
	CreatedAt    time.Time
	LastActivity time.Time
	Established  bool
	ConnectionID uint32
	CRCSeed      uint32
}

// Duration returns how long the session has been active.
func (s SessionStats) Duration() time.Duration {
	return s.LastActivity.Sub(s.CreatedAt)
}

// TotalPackets returns total packets in both directions.
func (s SessionStats) TotalPackets() uint64 {
	return s.PacketsIn + s.PacketsOut
}

// TotalBytes returns total bytes in both directions.
func (s SessionStats) TotalBytes() uint64 {
	return s.BytesIn + s.BytesOut
}

// MakeSessionKey creates a session key from packet information.
// Server ports are used to determine which endpoint is the server.
func MakeSessionKey(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, serverPorts []uint16) SessionKey {
	// Determine which side is the server based on port
	isServerSrc := false
	for _, sp := range serverPorts {
		if srcPort == sp {
			isServerSrc = true
			break
		}
	}

	if isServerSrc {
		// Source is server, destination is client
		return SessionKey{
			ClientIP:   dstIP.String(),
			ClientPort: dstPort,
			ServerIP:   srcIP.String(),
			ServerPort: srcPort,
		}
	}

	// Destination is server, source is client
	return SessionKey{
		ClientIP:   srcIP.String(),
		ClientPort: srcPort,
		ServerIP:   dstIP.String(),
		ServerPort: dstPort,
	}
}
