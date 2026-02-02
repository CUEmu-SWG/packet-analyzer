package soe

import (
	"sync"
	"sync/atomic"
	"time"
)

// Session manages the SOE protocol session state for passive analysis.
type Session struct {
	// Connection ID (client-generated, echoed by server)
	connectionID uint32

	// CRC seed for encryption/decryption (from server)
	crcSeed uint32

	// Sequence counters (observed)
	serverSequence uint32 // Last sequence seen from server
	clientSequence uint32 // Last sequence seen from client

	// Fragment reassembly (separate for each direction)
	serverFragmentBuffer []byte
	serverFragmentTotal  uint32
	serverFragmentOffset uint32
	clientFragmentBuffer []byte
	clientFragmentTotal  uint32
	clientFragmentOffset uint32

	// Connection state
	established  bool
	lastActivity time.Time

	mu sync.RWMutex
}

// NewSession creates a new SOE session for passive analysis.
func NewSession() *Session {
	return &Session{
		lastActivity: time.Now(),
	}
}

// ConnectionID returns the connection ID.
func (s *Session) ConnectionID() uint32 {
	return s.connectionID
}

// SetConnectionID sets the connection ID.
func (s *Session) SetConnectionID(id uint32) {
	s.connectionID = id
}

// CRCSeed returns the CRC seed.
func (s *Session) CRCSeed() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.crcSeed
}

// SetCRCSeed sets the CRC seed (from session response).
func (s *Session) SetCRCSeed(seed uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.crcSeed = seed
	s.established = true
}

// IsEstablished returns true if the session is established.
func (s *Session) IsEstablished() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.established
}

// ServerSequence returns the last observed server sequence.
func (s *Session) ServerSequence() uint16 {
	return uint16(atomic.LoadUint32(&s.serverSequence))
}

// UpdateServerSequence updates the observed server sequence.
func (s *Session) UpdateServerSequence(seq uint16) {
	atomic.StoreUint32(&s.serverSequence, uint32(seq))
}

// ClientSequence returns the last observed client sequence.
func (s *Session) ClientSequence() uint16 {
	return uint16(atomic.LoadUint32(&s.clientSequence))
}

// UpdateClientSequence updates the observed client sequence.
func (s *Session) UpdateClientSequence(seq uint16) {
	atomic.StoreUint32(&s.clientSequence, uint32(seq))
}

// UpdateActivity marks the session as active.
func (s *Session) UpdateActivity() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastActivity = time.Now()
}

// LastActivity returns the time of last activity.
func (s *Session) LastActivity() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastActivity
}

// Reset resets the session state.
func (s *Session) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.crcSeed = 0
	s.serverSequence = 0
	s.clientSequence = 0
	s.established = false
	s.serverFragmentBuffer = nil
	s.serverFragmentTotal = 0
	s.serverFragmentOffset = 0
	s.clientFragmentBuffer = nil
	s.clientFragmentTotal = 0
	s.clientFragmentOffset = 0
}

// BeginServerFragment starts server-side fragment reassembly.
func (s *Session) BeginServerFragment(totalSize uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverFragmentBuffer = make([]byte, 0, totalSize)
	s.serverFragmentTotal = totalSize
	s.serverFragmentOffset = 0
}

// AddServerFragment adds data to the server fragment buffer.
func (s *Session) AddServerFragment(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverFragmentBuffer = append(s.serverFragmentBuffer, data...)
	s.serverFragmentOffset += uint32(len(data))
}

// IsServerFragmentComplete returns true if all server fragments have been received.
func (s *Session) IsServerFragmentComplete() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.serverFragmentOffset >= s.serverFragmentTotal
}

// GetServerFragmentBuffer returns the reassembled server fragment buffer.
func (s *Session) GetServerFragmentBuffer() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.serverFragmentBuffer
}

// ClearServerFragment clears the server fragment buffer.
func (s *Session) ClearServerFragment() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverFragmentBuffer = nil
	s.serverFragmentTotal = 0
	s.serverFragmentOffset = 0
}

// HasPendingServerFragment returns true if there's a server fragment in progress.
func (s *Session) HasPendingServerFragment() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.serverFragmentTotal > 0 && s.serverFragmentOffset < s.serverFragmentTotal
}

// BeginClientFragment starts client-side fragment reassembly.
func (s *Session) BeginClientFragment(totalSize uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientFragmentBuffer = make([]byte, 0, totalSize)
	s.clientFragmentTotal = totalSize
	s.clientFragmentOffset = 0
}

// AddClientFragment adds data to the client fragment buffer.
func (s *Session) AddClientFragment(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientFragmentBuffer = append(s.clientFragmentBuffer, data...)
	s.clientFragmentOffset += uint32(len(data))
}

// IsClientFragmentComplete returns true if all client fragments have been received.
func (s *Session) IsClientFragmentComplete() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clientFragmentOffset >= s.clientFragmentTotal
}

// GetClientFragmentBuffer returns the reassembled client fragment buffer.
func (s *Session) GetClientFragmentBuffer() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clientFragmentBuffer
}

// ClearClientFragment clears the client fragment buffer.
func (s *Session) ClearClientFragment() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientFragmentBuffer = nil
	s.clientFragmentTotal = 0
	s.clientFragmentOffset = 0
}

// HasPendingClientFragment returns true if there's a client fragment in progress.
func (s *Session) HasPendingClientFragment() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clientFragmentTotal > 0 && s.clientFragmentOffset < s.clientFragmentTotal
}
