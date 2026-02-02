package decoder

import (
	"time"

	"1sudo/packet-analyzer/internal/capture"
	"1sudo/packet-analyzer/internal/session"
)

// GamePacket represents a fully decoded game packet.
type GamePacket struct {
	// Identification
	ID uint64

	// Timing
	Timestamp time.Time

	// Direction
	Direction capture.Direction

	// Session reference
	Session *session.Session

	// SOE layer information
	SOEOpcode   uint16
	SOEName     string
	Sequence    uint16
	WasEncrypted  bool
	WasCompressed bool
	CRCValid      bool

	// Game message information (for data channel packets)
	Prefix      uint16 // 2-byte prefix (operand count)
	GameOpcode  uint32 // 4-byte game message opcode
	OpcodeName  string // Looked up from definitions
	GamePayload []byte // Payload after game opcode

	// ObjectController specific (when GameOpcode == 0x80CE5E46)
	IsObjectController bool
	OCMHeader1         uint32 // Priority
	OCMHeader2         uint32 // Message type
	OCMTypeName        string // From objectcontrollers.txt
	ObjectID           uint64
	OCMPayload         []byte

	// Fragment information
	IsFragment  bool
	IsFirstFrag bool
	FragTotal   uint32

	// Multi-packet information
	IsMulti    bool
	SubPackets []*GamePacket

	// Raw data for hex dump
	RawData []byte
}

// Summary returns a short summary of the packet.
func (p *GamePacket) Summary() string {
	if p.IsObjectController {
		return p.OCMTypeName
	}
	if p.OpcodeName != "" {
		return p.OpcodeName
	}
	return p.SOEName
}

// DirectionArrow returns an arrow indicating direction.
func (p *GamePacket) DirectionArrow() string {
	if p.Direction == capture.DirectionInbound {
		return "←"
	}
	return "→"
}

// DirectionString returns a string representation of direction.
func (p *GamePacket) DirectionString() string {
	if p.Direction == capture.DirectionInbound {
		return "IN"
	}
	return "OUT"
}

// ObjectController opcode constant
const ObjectControllerOpcode = 0x80CE5E46

// Known game message prefixes
const (
	// Common message prefixes (operand counts)
	PrefixSingleOp   uint16 = 0x0001
	PrefixDoubleOp   uint16 = 0x0002
	PrefixTripleOp   uint16 = 0x0003
	PrefixQuadOp     uint16 = 0x0004
	PrefixQuintOp    uint16 = 0x0005
)
