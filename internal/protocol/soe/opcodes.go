package soe

// SOE Protocol opcodes (16-bit, big-endian in wire format)
const (
	// Session management
	OpcodeSessionRequest  uint16 = 0x0001
	OpcodeSessionResponse uint16 = 0x0002
	OpcodeMultiPacket     uint16 = 0x0003
	OpcodeDisconnect      uint16 = 0x0005
	OpcodePing            uint16 = 0x0006
	OpcodeNetStatusRequest  uint16 = 0x0007
	OpcodeNetStatusResponse uint16 = 0x0008

	// Data channel
	OpcodeDataChannel uint16 = 0x0009
	OpcodeFragmented  uint16 = 0x000D

	// Flow control
	OpcodeOutOfOrder  uint16 = 0x0011
	OpcodeAcknowledge uint16 = 0x0015

	// Multi-game message marker (sub-opcode within data channel)
	OpcodeMultiGameMessage uint16 = 0x0019
)

// SOE Protocol constants
const (
	// Maximum raw packet size
	MaxRawPacketSize = 496

	// Maximum payload in a multi-packet container
	MaxMultiPacketPayload = 460

	// Maximum fragment payload size (first fragment)
	MaxFirstFragmentPayload = 485 // 496 - 8 - 3 (opcode + reserved + totalSize + overhead)

	// Maximum fragment payload size (subsequent fragments)
	MaxSubsequentFragmentPayload = 489 // 496 - 4 - 3

	// Maximum total fragmented message size
	MaxFragmentedMessageSize = 1500000

	// CRC length in bytes
	CRCLength = 2

	// Compression flag position (from end, before CRC)
	CompressionFlagOffset = 3
)

// OpcodeName returns the human-readable name for an SOE opcode.
func OpcodeName(opcode uint16) string {
	switch opcode {
	case OpcodeSessionRequest:
		return "SessionRequest"
	case OpcodeSessionResponse:
		return "SessionResponse"
	case OpcodeMultiPacket:
		return "MultiPacket"
	case OpcodeDisconnect:
		return "Disconnect"
	case OpcodePing:
		return "Ping"
	case OpcodeNetStatusRequest:
		return "NetStatusRequest"
	case OpcodeNetStatusResponse:
		return "NetStatusResponse"
	case OpcodeDataChannel:
		return "DataChannel"
	case OpcodeFragmented:
		return "Fragmented"
	case OpcodeOutOfOrder:
		return "OutOfOrder"
	case OpcodeAcknowledge:
		return "Acknowledge"
	case OpcodeMultiGameMessage:
		return "MultiGameMessage"
	default:
		return "Unknown"
	}
}
