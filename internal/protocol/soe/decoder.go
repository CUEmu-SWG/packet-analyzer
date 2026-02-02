package soe

import (
	"1sudo/packet-analyzer/internal/protocol"
)

// Direction indicates packet direction.
type Direction int

const (
	DirectionServerToClient Direction = iota
	DirectionClientToServer
)

func (d Direction) String() string {
	if d == DirectionServerToClient {
		return "Server->Client"
	}
	return "Client->Server"
}

// DecodedPacket represents a decoded SOE packet.
type DecodedPacket struct {
	// SOE layer info
	Opcode     uint16
	OpcodeName string
	Sequence   uint16
	Direction  Direction

	// Decryption/decompression status
	WasEncrypted   bool
	WasCompressed  bool
	CRCValid       bool

	// Game payload (after decryption/decompression, trailer removed)
	GamePayload []byte

	// For fragmented packets
	IsFragment  bool
	IsFirstFrag bool
	FragTotal   uint32

	// For multi-packet containers
	IsMulti    bool
	SubPackets [][]byte

	// Raw data for analysis
	RawData []byte
}

// Decoder handles passive decoding of SOE packets.
type Decoder struct{}

// NewDecoder creates a new SOE packet decoder.
func NewDecoder() *Decoder {
	return &Decoder{}
}

// DecodePacket decodes a captured packet using the session's CRC seed.
// This is a passive decoder - it doesn't modify session state beyond what's needed for tracking.
//
// Parameters:
//   - data: raw packet data from network capture
//   - session: the session for this connection (may be nil for session negotiation)
//   - direction: packet direction (server->client or client->server)
//
// Returns the decoded packet information.
func (d *Decoder) DecodePacket(data []byte, session *Session, direction Direction) (*DecodedPacket, error) {
	if len(data) < 2 {
		return nil, protocol.ErrBufferUnderflow
	}

	result := &DecodedPacket{
		Direction: direction,
		RawData:   append([]byte(nil), data...), // Copy raw data
	}

	// Extract opcode (always big-endian, always first 2 bytes)
	result.Opcode = GetOpcode(data)
	result.OpcodeName = OpcodeName(result.Opcode)

	// Handle session negotiation packets (not encrypted)
	switch result.Opcode {
	case OpcodeSessionRequest:
		connID, err := ParseSessionRequest(data)
		if err != nil {
			return nil, err
		}
		// Store connection ID if session provided
		if session != nil {
			session.SetConnectionID(connID)
		}
		result.GamePayload = data[2:] // Everything after opcode
		return result, nil

	case OpcodeSessionResponse:
		connID, crcSeed, err := ParseSessionResponse(data)
		if err != nil {
			return nil, err
		}
		// Store CRC seed in session
		if session != nil {
			session.SetConnectionID(connID)
			session.SetCRCSeed(crcSeed)
		}
		result.GamePayload = data[2:]
		return result, nil

	case OpcodePing:
		// Ping packets have no payload beyond opcode
		return result, nil

	case OpcodeDisconnect:
		result.GamePayload = data[2:]
		return result, nil
	}

	// For other packets, we need an established session with CRC seed
	if session == nil || !session.IsEstablished() {
		// Can't decrypt without session, return raw
		result.GamePayload = data
		return result, nil
	}

	seed := session.CRCSeed()

	// Make a copy of data for decryption (don't modify original)
	processed := append([]byte(nil), data...)

	// Verify CRC first (on encrypted data)
	result.CRCValid = protocol.TestCRC(processed, CRCLength, seed)

	// Decrypt the packet
	result.WasEncrypted = true
	protocol.Decrypt(processed, seed)

	// Read compression flag (at len-3, after decryption)
	compFlag := byte(0)
	if len(processed) >= 3 {
		compFlag = processed[len(processed)-3]
	}

	// Remove trailer (compression flag + CRC)
	if len(processed) >= 3 {
		processed = processed[:len(processed)-3]
	}

	// Decompress if needed
	if compFlag == protocol.CompressionFlagCompressed {
		result.WasCompressed = true
		opcodeLen := protocol.GetOpcodeLen(processed[0])
		decompressed, err := protocol.Decompress(processed, opcodeLen)
		if err != nil {
			// Decompression failed, return what we have
			result.GamePayload = processed
			return result, nil
		}
		processed = decompressed
	}

	// Extract sequence for sequenced packets
	switch result.Opcode {
	case OpcodeDataChannel, OpcodeFragmented, OpcodeMultiPacket:
		result.Sequence = GetSequence(processed)
		// Update session sequence tracking
		if direction == DirectionServerToClient {
			session.UpdateServerSequence(result.Sequence)
		} else {
			session.UpdateClientSequence(result.Sequence)
		}
	case OpcodeAcknowledge, OpcodeOutOfOrder:
		result.Sequence = GetSequence(processed)
	}

	// Handle specific packet types
	switch result.Opcode {
	case OpcodeDataChannel:
		info, err := ParseDataChannel(processed)
		if err == nil {
			result.GamePayload = info.Payload
		} else {
			result.GamePayload = processed[4:] // Skip opcode + sequence
		}

	case OpcodeFragmented:
		result.IsFragment = true
		// Determine if first fragment based on session state
		var isFirst bool
		if direction == DirectionServerToClient {
			isFirst = !session.HasPendingServerFragment()
		} else {
			isFirst = !session.HasPendingClientFragment()
		}
		result.IsFirstFrag = isFirst

		info, err := ParseFragmentedPacket(processed, isFirst)
		if err == nil {
			result.FragTotal = info.TotalSize
			result.GamePayload = info.Payload

			// Handle fragment reassembly
			if isFirst {
				if direction == DirectionServerToClient {
					session.BeginServerFragment(info.TotalSize)
					session.AddServerFragment(info.Payload)
				} else {
					session.BeginClientFragment(info.TotalSize)
					session.AddClientFragment(info.Payload)
				}
			} else {
				if direction == DirectionServerToClient {
					session.AddServerFragment(info.Payload)
					if session.IsServerFragmentComplete() {
						result.GamePayload = session.GetServerFragmentBuffer()
						session.ClearServerFragment()
					}
				} else {
					session.AddClientFragment(info.Payload)
					if session.IsClientFragmentComplete() {
						result.GamePayload = session.GetClientFragmentBuffer()
						session.ClearClientFragment()
					}
				}
			}
		}

	case OpcodeMultiPacket:
		result.IsMulti = true
		info, err := ParseMultiPacket(processed)
		if err == nil {
			result.SubPackets = info.Packets
			// For multi-packet, the "payload" is all sub-packets concatenated
			// But we store them separately for individual processing
		}

	case OpcodeAcknowledge, OpcodeOutOfOrder:
		// These just have sequence, no game payload
		result.GamePayload = nil

	default:
		// Unknown packet type, return payload after opcode
		if len(processed) > 2 {
			result.GamePayload = processed[2:]
		}
	}

	// Update session activity
	if session != nil {
		session.UpdateActivity()
	}

	return result, nil
}

// DecodeMultiPacketContents decodes the individual packets within a multi-packet container.
func (d *Decoder) DecodeMultiPacketContents(subPackets [][]byte, session *Session, direction Direction) ([]*DecodedPacket, error) {
	var results []*DecodedPacket

	for _, pkt := range subPackets {
		// Sub-packets are already decrypted/decompressed
		// They just need opcode parsing
		if len(pkt) < 2 {
			continue
		}

		result := &DecodedPacket{
			Direction: direction,
			RawData:   pkt,
		}

		// Check if this is a game message (starts with operand count)
		// or another SOE packet
		opcode := GetOpcode(pkt)

		// If opcode looks like an SOE opcode, parse it
		if opcode <= 0x001F {
			result.Opcode = opcode
			result.OpcodeName = OpcodeName(opcode)
			if len(pkt) > 2 {
				result.GamePayload = pkt[2:]
			}
		} else {
			// This is a game message, not an SOE packet
			result.OpcodeName = "GameMessage"
			result.GamePayload = pkt
		}

		results = append(results, result)
	}

	return results, nil
}
