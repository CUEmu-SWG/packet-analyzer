package protocol

import (
	"bytes"
	"compress/zlib"
	"io"
)

const (
	// MaxDecompressedSize is the maximum size of decompressed data (800 bytes per SWGEmu).
	MaxDecompressedSize = 800

	// CompressionFlagCompressed indicates the packet was compressed.
	CompressionFlagCompressed = 0x01

	// CompressionFlagUncompressed indicates the packet was not compressed.
	CompressionFlagUncompressed = 0x00
)

// Compress compresses packet payload using zlib.
// Based on SWGEmu BaseProtocol::compress (BaseProtocol.cpp:233-303).
//
// The packet structure:
// [Opcode: 1-2 bytes][Payload][Compression Flag: 1 byte][CRC: 2 bytes]
//
// Compression is applied to the payload only (after opcode, before compression flag).
// If the compressed size >= original size - 3, compression is skipped and flag is set to 0.
//
// Parameters:
//   - data: full packet data with opcode and trailer space
//   - opcodeLen: length of opcode (1 or 2 bytes)
//
// Returns:
//   - compressed data with updated compression flag
//   - bool indicating if compression was actually applied
//   - error if compression failed
func Compress(data []byte, opcodeLen int) ([]byte, bool, error) {
	if len(data) < opcodeLen+3 {
		// Too small to compress (need at least opcode + flag + CRC)
		return data, false, nil
	}

	// Extract opcode and payload
	opcode := data[:opcodeLen]
	// Payload is between opcode and last 3 bytes (compression flag + CRC)
	payloadEnd := len(data) - 3
	payload := data[opcodeLen:payloadEnd]

	if len(payload) == 0 {
		return data, false, nil
	}

	// Compress payload
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	_, err := w.Write(payload)
	if err != nil {
		return data, false, err
	}
	err = w.Close()
	if err != nil {
		return data, false, err
	}

	compressed := buf.Bytes()

	// Check if compression is worth it
	// Compressed size + 3 (overhead) must be less than original
	if len(compressed)+3 >= len(data) {
		// Not worth compressing, set flag to 0
		data[len(data)-3] = CompressionFlagUncompressed
		return data, false, nil
	}

	// Build new packet with compressed payload
	newData := make([]byte, 0, opcodeLen+len(compressed)+3)
	newData = append(newData, opcode...)
	newData = append(newData, compressed...)
	newData = append(newData, CompressionFlagCompressed) // Compression flag
	newData = append(newData, data[len(data)-2:]...)     // CRC (preserve original placeholder)

	return newData, true, nil
}

// Decompress decompresses packet payload using zlib.
// Based on SWGEmu BaseProtocol::decompress (BaseProtocol.cpp:183-231).
//
// Parameters:
//   - data: packet data with compressed payload (trailer already removed)
//   - opcodeLen: length of opcode (1 or 2 bytes)
//
// Returns:
//   - decompressed data
//   - error if decompression failed
func Decompress(data []byte, opcodeLen int) ([]byte, error) {
	if len(data) <= opcodeLen {
		return data, nil
	}

	// Extract components (no trailer - already removed)
	opcode := data[:opcodeLen]
	compressedPayload := data[opcodeLen:]

	if len(compressedPayload) == 0 {
		return data, nil
	}

	// Decompress
	r, err := zlib.NewReader(bytes.NewReader(compressedPayload))
	if err != nil {
		return nil, err
	}
	defer r.Close()

	// Read decompressed data with size limit
	decompressed := make([]byte, 0, MaxDecompressedSize)
	buf := make([]byte, 1024)
	totalRead := 0
	for {
		n, err := r.Read(buf)
		if n > 0 {
			totalRead += n
			if totalRead > MaxDecompressedSize*10 { // Allow some buffer beyond max
				break
			}
			decompressed = append(decompressed, buf[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}

	// Build new packet with decompressed payload
	newData := make([]byte, 0, opcodeLen+len(decompressed))
	newData = append(newData, opcode...)
	newData = append(newData, decompressed...)

	return newData, nil
}

// GetOpcodeLen returns the opcode length based on the first byte.
// If the first byte is 0x00, the opcode is 2 bytes; otherwise 1 byte.
func GetOpcodeLen(firstByte byte) int {
	if firstByte == 0x00 {
		return 2
	}
	return 1
}

// CompressPayload compresses packet payload using zlib (no trailer handling).
// The header (opcode + sequence) is preserved, only the payload is compressed.
//
// Parameters:
//   - data: packet data [opcode][sequence][payload] - no trailer
//   - opcodeLen: length of opcode (1 or 2 bytes)
//
// Returns:
//   - compressed packet [opcode][sequence][compressed_payload]
//   - bool indicating if compression was actually applied
//   - error if compression failed
func CompressPayload(data []byte, opcodeLen int) ([]byte, bool, error) {
	// Header is opcode + 2-byte sequence
	headerLen := opcodeLen + 2
	if len(data) <= headerLen {
		return data, false, nil
	}

	header := data[:headerLen]
	payload := data[headerLen:]

	if len(payload) == 0 {
		return data, false, nil
	}

	// Compress payload
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	_, err := w.Write(payload)
	if err != nil {
		return data, false, err
	}
	err = w.Close()
	if err != nil {
		return data, false, err
	}

	compressed := buf.Bytes()

	// Check if compression is worth it (must save at least a few bytes)
	if len(compressed) >= len(payload) {
		return data, false, nil
	}

	// Build new packet with compressed payload
	newData := make([]byte, 0, headerLen+len(compressed))
	newData = append(newData, header...)
	newData = append(newData, compressed...)

	return newData, true, nil
}
