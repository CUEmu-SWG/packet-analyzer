package soe

import (
	"1sudo/packet-analyzer/internal/protocol"
)

// ParseSessionRequest parses a session request packet (0x0001).
// Sent from client to server to initiate session.
//
// Structure:
// [0x0001: 2 bytes opcode (big-endian)]
// [0x0000: 2 bytes reserved]
// [0x0001: 2 bytes version]
// [connID: 4 bytes connection ID]
// Total: 10 bytes
func ParseSessionRequest(data []byte) (connectionID uint32, err error) {
	if len(data) < 10 {
		return 0, protocol.ErrBufferUnderflow
	}

	buf := protocol.NewBufferFromBytes(data)

	// Skip opcode (already parsed)
	buf.Skip(2)

	// Skip reserved
	buf.Skip(2)

	// Skip version
	buf.Skip(2)

	// Connection ID (little-endian)
	connectionID, _ = buf.ReadInt()

	return connectionID, nil
}

// ParseSessionResponse parses a session response packet (0x0002).
// Received from server with connection ID echo and CRC seed.
//
// Structure:
// [0x0002: 2 bytes opcode]
// [connID: 4 bytes connection ID (echo)]
// [seed: 4 bytes CRC seed (big-endian)]
// [flags: 7 bytes configuration]
// Total: 17 bytes
func ParseSessionResponse(data []byte) (connectionID uint32, crcSeed uint32, err error) {
	if len(data) < 17 {
		return 0, 0, protocol.ErrBufferUnderflow
	}

	buf := protocol.NewBufferFromBytes(data)

	// Skip opcode (already parsed)
	buf.Skip(2)

	// Connection ID
	connectionID, _ = buf.ReadInt()

	// CRC seed is in big-endian
	crcSeed, _ = buf.ReadIntBE()

	return connectionID, crcSeed, nil
}

// ParseDisconnect parses a disconnect packet (0x0005).
//
// Structure:
// [0x0005: 2 bytes opcode (big-endian)]
// [connID: 4 bytes connection ID]
// [reason: 2 bytes reason code (big-endian)]
// Total: 8 bytes
func ParseDisconnect(data []byte) (connectionID uint32, reason uint16, err error) {
	if len(data) < 8 {
		return 0, 0, protocol.ErrBufferUnderflow
	}

	buf := protocol.NewBufferFromBytes(data)
	buf.Skip(2) // opcode

	connectionID, _ = buf.ReadInt()
	reason, _ = buf.ReadShortBE()

	return connectionID, reason, nil
}

// NetStatusResponse holds parsed net status data.
type NetStatusResponse struct {
	ClientTickCount     uint16
	ServerSyncStampLong uint32
	ClientPacketsSent   uint32
	ClientPacketsRecv   uint32
	ServerPacketsSent   uint32
	ServerPacketsRecv   uint32
}

// ParseNetStatusResponse parses a net status response packet (0x0008).
//
// Structure:
// [0x0008: 2 bytes opcode]
// [clientTickCount: 2 bytes]
// ... (additional fields)
func ParseNetStatusResponse(data []byte) (*NetStatusResponse, error) {
	if len(data) < 40 {
		return nil, protocol.ErrBufferUnderflow
	}

	buf := protocol.NewBufferFromBytes(data)
	buf.Skip(2) // opcode

	resp := &NetStatusResponse{}
	resp.ClientTickCount, _ = buf.ReadShort()
	resp.ServerSyncStampLong, _ = buf.ReadInt()
	resp.ClientPacketsSent, _ = buf.ReadInt()
	resp.ClientPacketsRecv, _ = buf.ReadInt()
	resp.ServerPacketsSent, _ = buf.ReadInt()
	resp.ServerPacketsRecv, _ = buf.ReadInt()

	return resp, nil
}

// GetOpcode extracts the opcode from a packet (big-endian).
func GetOpcode(data []byte) uint16 {
	if len(data) < 2 {
		return 0
	}
	return uint16(data[0])<<8 | uint16(data[1])
}

// GetSequence extracts the sequence number from a packet (big-endian).
// Only valid for packets that have sequence (0x0009, 0x000D, 0x0003).
func GetSequence(data []byte) uint16 {
	if len(data) < 4 {
		return 0
	}
	return uint16(data[2])<<8 | uint16(data[3])
}

// ReadBlockSize reads a block size in the SOE format.
// If size < 255: single byte
// If size >= 255: 0xFF followed by 2-byte big-endian size
func ReadBlockSize(buf *protocol.Buffer) (int, error) {
	b, err := buf.ReadByte()
	if err != nil {
		return 0, err
	}
	if b < 0xFF {
		return int(b), nil
	}
	size, err := buf.ReadShortBE()
	if err != nil {
		return 0, err
	}
	return int(size), nil
}

// FragmentInfo contains information about a fragmented packet.
type FragmentInfo struct {
	Sequence  uint16
	TotalSize uint32 // Only valid for first fragment
	IsFirst   bool
	Payload   []byte
}

// ParseFragmentedPacket parses a fragmented packet (0x000D).
//
// Structure (first fragment):
// [0x000D: 2 bytes opcode (big-endian)]
// [sequence: 2 bytes (big-endian)]
// [totalSize: 4 bytes (big-endian)]
// [payload: variable]
//
// Structure (subsequent fragments):
// [0x000D: 2 bytes opcode (big-endian)]
// [sequence: 2 bytes (big-endian)]
// [payload: variable]
func ParseFragmentedPacket(data []byte, isFirst bool) (*FragmentInfo, error) {
	if len(data) < 4 {
		return nil, protocol.ErrBufferUnderflow
	}

	buf := protocol.NewBufferFromBytes(data)
	buf.Skip(2) // opcode

	info := &FragmentInfo{IsFirst: isFirst}
	info.Sequence, _ = buf.ReadShortBE()

	if isFirst {
		if buf.Remaining() < 4 {
			return nil, protocol.ErrBufferUnderflow
		}
		info.TotalSize, _ = buf.ReadIntBE()
	}

	// Remaining data is payload
	info.Payload, _ = buf.ReadBytes(buf.Remaining())

	return info, nil
}

// DataChannelInfo contains information about a data channel packet.
type DataChannelInfo struct {
	Sequence uint16
	Payload  []byte
}

// ParseDataChannel parses a data channel packet (0x0009).
//
// Structure:
// [0x0009: 2 bytes opcode (big-endian)]
// [sequence: 2 bytes (big-endian)]
// [payload: variable]
func ParseDataChannel(data []byte) (*DataChannelInfo, error) {
	if len(data) < 4 {
		return nil, protocol.ErrBufferUnderflow
	}

	buf := protocol.NewBufferFromBytes(data)
	buf.Skip(2) // opcode

	info := &DataChannelInfo{}
	info.Sequence, _ = buf.ReadShortBE()
	info.Payload, _ = buf.ReadBytes(buf.Remaining())

	return info, nil
}

// MultiPacketInfo contains information about a multi-packet container.
type MultiPacketInfo struct {
	Sequence uint16
	Packets  [][]byte
}

// ParseMultiPacket parses a multi-packet container (0x0003).
//
// Structure:
// [0x0003: 2 bytes opcode (big-endian)]
// [sequence: 2 bytes (big-endian)]
// [packets: variable - each with size prefix]
func ParseMultiPacket(data []byte) (*MultiPacketInfo, error) {
	if len(data) < 4 {
		return nil, protocol.ErrBufferUnderflow
	}

	buf := protocol.NewBufferFromBytes(data)
	buf.Skip(2) // opcode

	info := &MultiPacketInfo{}
	info.Sequence, _ = buf.ReadShortBE()

	// Read sub-packets
	for buf.Remaining() > 0 {
		size, err := ReadBlockSize(buf)
		if err != nil {
			break
		}
		if size > buf.Remaining() {
			break
		}
		packet, err := buf.ReadBytes(size)
		if err != nil {
			break
		}
		info.Packets = append(info.Packets, packet)
	}

	return info, nil
}
