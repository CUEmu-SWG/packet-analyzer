package protocol

// Encrypt applies XOR stream cipher encryption to packet data.
// Based on SWGEmu BaseProtocol::encrypt (BaseProtocol.cpp:107-142).
//
// The algorithm:
// 1. Skip only the opcode (1 or 2 bytes depending on first byte)
// 2. XOR each 4-byte block with the seed, then seed becomes the encrypted value
// 3. XOR remaining bytes with the low byte of the current seed
//
// IMPORTANT: The packet MUST include the compression flag before calling this.
// The last 2 bytes (CRC space) are NOT encrypted.
// Structure: [opcode: 1-2][seq: 2][payload][comp_flag: 1][crc_space: 2]
//
// Parameters:
//   - data: packet data WITH compression flag but space for CRC (modified in place)
//   - seed: CRC seed from session negotiation
//
// Returns: the final seed value after encryption (for chaining if needed)
func Encrypt(data []byte, seed uint32) uint32 {
	nLength := len(data)
	if nLength == 0 {
		return seed
	}

	// Determine header offset based on opcode format
	// If first byte is 0x00, opcode is 2 bytes; otherwise 1 byte
	// We subtract 4 (for 2-byte opcode) or 3 (for 1-byte opcode):
	// - 2 or 1 for the opcode at the start (not encrypted)
	// - 2 for the CRC at the end (not encrypted)
	var offset int
	if data[0] == 0x00 {
		offset = 2 // 2-byte opcode
		nLength -= 4 // opcode(2) + crc(2) not encrypted
	} else {
		offset = 1 // 1-byte opcode
		nLength -= 3 // opcode(1) + crc(2) not encrypted
	}

	if nLength <= 0 {
		return seed
	}

	// Encrypt 4-byte blocks
	pos := offset
	blockCount := nLength / 4
	for i := 0; i < blockCount; i++ {
		// Read 4-byte block (little-endian)
		block := uint32(data[pos]) |
			uint32(data[pos+1])<<8 |
			uint32(data[pos+2])<<16 |
			uint32(data[pos+3])<<24

		// XOR with seed
		block ^= seed

		// Write encrypted block back (little-endian)
		data[pos] = byte(block)
		data[pos+1] = byte(block >> 8)
		data[pos+2] = byte(block >> 16)
		data[pos+3] = byte(block >> 24)

		// Seed becomes the encrypted value (key chaining)
		seed = block
		pos += 4
	}

	// Encrypt remaining bytes with low byte of seed
	byteCount := nLength % 4
	for i := 0; i < byteCount; i++ {
		data[pos] ^= byte(seed)
		pos++
	}

	return seed
}

// Decrypt applies XOR stream cipher decryption to packet data.
// Based on SWGEmu BaseProtocol::decrypt (BaseProtocol.cpp:144-181).
//
// The algorithm is the inverse of encryption:
// 1. Skip only the opcode (1 or 2 bytes depending on first byte)
// 2. For each 4-byte block: save encrypted value, XOR with seed, then seed becomes saved value
// 3. XOR remaining bytes with the low byte of the current seed
//
// IMPORTANT: The packet must include the full trailer (comp_flag + CRC).
// The last 2 bytes (CRC) are NOT encrypted.
// Structure: [opcode: 1-2][encrypted seq+payload+comp_flag][crc: 2]
//
// Parameters:
//   - data: packet data WITH full trailer (modified in place)
//   - seed: CRC seed from session negotiation
//
// Returns: the final seed value after decryption
func Decrypt(data []byte, seed uint32) uint32 {
	nLength := len(data)
	if nLength == 0 {
		return seed
	}

	// Determine header offset based on opcode format
	// If first byte is 0x00, opcode is 2 bytes; otherwise 1 byte
	// We subtract 4 (for 2-byte opcode) or 3 (for 1-byte opcode):
	// - 2 or 1 for the opcode at the start (not encrypted)
	// - 2 for the CRC at the end (not encrypted)
	var offset int
	if data[0] == 0x00 {
		offset = 2 // 2-byte opcode
		nLength -= 4 // opcode(2) + crc(2) not encrypted
	} else {
		offset = 1 // 1-byte opcode
		nLength -= 3 // opcode(1) + crc(2) not encrypted
	}

	if nLength <= 0 {
		return seed
	}

	// Decrypt 4-byte blocks
	pos := offset
	blockCount := nLength / 4
	for i := 0; i < blockCount; i++ {
		// Read encrypted 4-byte block (little-endian)
		encrypted := uint32(data[pos]) |
			uint32(data[pos+1])<<8 |
			uint32(data[pos+2])<<16 |
			uint32(data[pos+3])<<24

		// Save encrypted value before decryption
		temp := encrypted

		// XOR with seed to decrypt
		decrypted := encrypted ^ seed

		// Write decrypted block back (little-endian)
		data[pos] = byte(decrypted)
		data[pos+1] = byte(decrypted >> 8)
		data[pos+2] = byte(decrypted >> 16)
		data[pos+3] = byte(decrypted >> 24)

		// Seed becomes the encrypted value (key chaining)
		seed = temp
		pos += 4
	}

	// Decrypt remaining bytes with low byte of seed
	byteCount := nLength % 4
	for i := 0; i < byteCount; i++ {
		data[pos] ^= byte(seed)
		pos++
	}

	return seed
}
