package decoder

import (
	"encoding/binary"
	"sync/atomic"
	"time"

	"1sudo/packet-analyzer/internal/capture"
	"1sudo/packet-analyzer/internal/protocol/soe"
	"1sudo/packet-analyzer/internal/session"
)

// Decoder decodes game packets using loaded definitions.
type Decoder struct {
	definitions *Definitions
	packetID    uint64
}

// NewDecoder creates a new game packet decoder.
func NewDecoder(defs *Definitions) *Decoder {
	return &Decoder{
		definitions: defs,
	}
}

// nextID generates a unique packet ID.
func (d *Decoder) nextID() uint64 {
	return atomic.AddUint64(&d.packetID, 1)
}

// DecodePacket decodes a captured packet into a GamePacket.
func (d *Decoder) DecodePacket(
	captured capture.CapturedPacket,
	sess *session.Session,
	soeDecoded *soe.DecodedPacket,
) *GamePacket {
	pkt := &GamePacket{
		ID:            d.nextID(),
		Timestamp:     captured.Timestamp,
		Direction:     captured.Direction,
		Session:       sess,
		SOEOpcode:     soeDecoded.Opcode,
		SOEName:       soeDecoded.OpcodeName,
		Sequence:      soeDecoded.Sequence,
		WasEncrypted:  soeDecoded.WasEncrypted,
		WasCompressed: soeDecoded.WasCompressed,
		CRCValid:      soeDecoded.CRCValid,
		IsFragment:    soeDecoded.IsFragment,
		IsFirstFrag:   soeDecoded.IsFirstFrag,
		FragTotal:     soeDecoded.FragTotal,
		IsMulti:       soeDecoded.IsMulti,
		RawData:       captured.Data,
	}

	// Decode game message from payload
	if len(soeDecoded.GamePayload) > 0 {
		d.decodeGameMessage(pkt, soeDecoded.GamePayload)
	}

	// Handle multi-packet sub-packets
	if soeDecoded.IsMulti && len(soeDecoded.SubPackets) > 0 {
		for _, subData := range soeDecoded.SubPackets {
			subPkt := &GamePacket{
				ID:        d.nextID(),
				Timestamp: captured.Timestamp,
				Direction: captured.Direction,
				Session:   sess,
				RawData:   subData,
			}
			d.decodeGameMessage(subPkt, subData)
			pkt.SubPackets = append(pkt.SubPackets, subPkt)
		}
	}

	return pkt
}

// decodeGameMessage decodes the game message portion of a packet.
func (d *Decoder) decodeGameMessage(pkt *GamePacket, data []byte) {
	if len(data) < 6 {
		// Not enough data for prefix + opcode
		pkt.GamePayload = data
		return
	}

	// Read 2-byte prefix (operand count) - little-endian
	pkt.Prefix = binary.LittleEndian.Uint16(data[0:2])

	// Read 4-byte game opcode - little-endian
	pkt.GameOpcode = binary.LittleEndian.Uint32(data[2:6])

	// Look up opcode name
	pkt.OpcodeName = d.definitions.GetPacketName(pkt.GameOpcode)

	// Store remaining payload
	if len(data) > 6 {
		pkt.GamePayload = data[6:]
	}

	// Check for ObjectController message
	if pkt.GameOpcode == ObjectControllerOpcode {
		d.decodeObjectController(pkt, data[6:])
	}
}

// decodeObjectController decodes an ObjectController message.
// Structure after opcode:
// [header1: 4 bytes] - priority
// [header2: 4 bytes] - message type (matches objectcontrollers.txt)
// [objectID: 8 bytes] - target object ID
// [reserved: 4 bytes] - server->client only (may be present)
// [payload: variable]
func (d *Decoder) decodeObjectController(pkt *GamePacket, data []byte) {
	pkt.IsObjectController = true

	if len(data) < 16 {
		return
	}

	// Read header1 (priority) - little-endian
	pkt.OCMHeader1 = binary.LittleEndian.Uint32(data[0:4])

	// Read header2 (message type) - little-endian
	pkt.OCMHeader2 = binary.LittleEndian.Uint32(data[4:8])

	// Look up message type name
	pkt.OCMTypeName = d.definitions.GetObjectControllerType(pkt.OCMHeader2)

	// Read object ID - little-endian
	pkt.ObjectID = binary.LittleEndian.Uint64(data[8:16])

	// Remaining is payload (may include 4-byte reserved for server->client)
	if len(data) > 16 {
		// For server->client messages, skip the 4-byte reserved field
		if pkt.Direction == capture.DirectionInbound && len(data) > 20 {
			pkt.OCMPayload = data[20:]
		} else {
			pkt.OCMPayload = data[16:]
		}
	}
}

// ProcessResult represents the result of processing a packet.
type ProcessResult struct {
	Session *session.Session
	Packet  *GamePacket
	Error   error
}

// Processor combines session tracking and packet decoding.
type Processor struct {
	tracker     *session.Tracker
	decoder     *Decoder
	definitions *Definitions
}

// NewProcessor creates a new packet processor.
func NewProcessor(defs *Definitions, serverPorts []uint16) *Processor {
	return &Processor{
		tracker:     session.NewTracker(serverPorts),
		decoder:     NewDecoder(defs),
		definitions: defs,
	}
}

// Process processes a captured packet and returns the result.
func (p *Processor) Process(captured capture.CapturedPacket) ProcessResult {
	// Get or create session and decode SOE packet
	sess, soeDecoded, err := p.tracker.ProcessPacket(captured)
	if err != nil {
		return ProcessResult{Session: sess, Error: err}
	}

	// Decode game packet
	gamePkt := p.decoder.DecodePacket(captured, sess, soeDecoded)

	return ProcessResult{
		Session: sess,
		Packet:  gamePkt,
	}
}

// Tracker returns the session tracker.
func (p *Processor) Tracker() *session.Tracker {
	return p.tracker
}

// Definitions returns the loaded definitions.
func (p *Processor) Definitions() *Definitions {
	return p.definitions
}

// PacketHandler is a callback for processed packets.
type PacketHandler func(ProcessResult)

// StartProcessing starts processing packets from a source.
func (p *Processor) StartProcessing(source capture.PacketSource, handler PacketHandler) {
	for pkt := range source.Packets() {
		result := p.Process(pkt)
		if handler != nil {
			handler(result)
		}
	}
}

// HexDump returns a hex dump of the given data.
func HexDump(data []byte, maxLen int) string {
	if maxLen > 0 && len(data) > maxLen {
		data = data[:maxLen]
	}

	var result string
	for i, b := range data {
		if i > 0 && i%16 == 0 {
			result += "\n"
		} else if i > 0 {
			result += " "
		}
		result += hexByte(b)
	}
	return result
}

func hexByte(b byte) string {
	const hex = "0123456789ABCDEF"
	return string(hex[b>>4]) + string(hex[b&0x0F])
}

// FormatTimestamp formats a timestamp for display.
func FormatTimestamp(t time.Time) string {
	return t.Format("15:04:05.000")
}
