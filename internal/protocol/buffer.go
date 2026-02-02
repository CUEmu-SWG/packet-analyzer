package protocol

import (
	"encoding/binary"
	"errors"
	"math"
	"unicode/utf16"
)

var (
	ErrBufferOverflow  = errors.New("buffer overflow")
	ErrBufferUnderflow = errors.New("buffer underflow")
)

// Buffer provides binary read/write utilities matching SWG packet format.
// Default byte order is little-endian.
type Buffer struct {
	data   []byte
	offset int
}

// NewBuffer creates a new buffer with initial capacity.
func NewBuffer(capacity int) *Buffer {
	return &Buffer{
		data:   make([]byte, 0, capacity),
		offset: 0,
	}
}

// NewBufferFromBytes wraps existing bytes in a buffer for reading.
func NewBufferFromBytes(data []byte) *Buffer {
	return &Buffer{
		data:   data,
		offset: 0,
	}
}

// Reset clears the buffer and resets offset.
func (b *Buffer) Reset() {
	b.data = b.data[:0]
	b.offset = 0
}

// Bytes returns the underlying byte slice.
func (b *Buffer) Bytes() []byte {
	return b.data
}

// Len returns the current length of data.
func (b *Buffer) Len() int {
	return len(b.data)
}

// Remaining returns bytes remaining to read.
func (b *Buffer) Remaining() int {
	return len(b.data) - b.offset
}

// Offset returns the current read offset.
func (b *Buffer) Offset() int {
	return b.offset
}

// SetOffset sets the read offset.
func (b *Buffer) SetOffset(offset int) {
	b.offset = offset
}

// Skip advances the read offset by n bytes.
func (b *Buffer) Skip(n int) error {
	if b.offset+n > len(b.data) {
		return ErrBufferUnderflow
	}
	b.offset += n
	return nil
}

// Seek sets the read offset to a specific position.
func (b *Buffer) Seek(pos int) error {
	if pos < 0 || pos > len(b.data) {
		return ErrBufferOverflow
	}
	b.offset = pos
	return nil
}

// grow ensures the buffer has capacity for n more bytes.
func (b *Buffer) grow(n int) {
	if cap(b.data) < len(b.data)+n {
		newCap := cap(b.data) * 2
		if newCap < len(b.data)+n {
			newCap = len(b.data) + n
		}
		newData := make([]byte, len(b.data), newCap)
		copy(newData, b.data)
		b.data = newData
	}
}

// --- Write Methods ---

// WriteByte writes a single byte.
func (b *Buffer) WriteByte(v byte) {
	b.grow(1)
	b.data = append(b.data, v)
}

// WriteShort writes a 16-bit unsigned integer (little-endian).
func (b *Buffer) WriteShort(v uint16) {
	b.grow(2)
	b.data = append(b.data, byte(v), byte(v>>8))
}

// WriteShortBE writes a 16-bit unsigned integer (big-endian/network order).
func (b *Buffer) WriteShortBE(v uint16) {
	b.grow(2)
	b.data = append(b.data, byte(v>>8), byte(v))
}

// WriteInt writes a 32-bit unsigned integer (little-endian).
func (b *Buffer) WriteInt(v uint32) {
	b.grow(4)
	b.data = append(b.data, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

// WriteIntBE writes a 32-bit unsigned integer (big-endian/network order).
func (b *Buffer) WriteIntBE(v uint32) {
	b.grow(4)
	b.data = append(b.data, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// WriteLong writes a 64-bit unsigned integer (little-endian).
func (b *Buffer) WriteLong(v uint64) {
	b.grow(8)
	b.data = append(b.data,
		byte(v), byte(v>>8), byte(v>>16), byte(v>>24),
		byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56))
}

// WriteLongBE writes a 64-bit unsigned integer (big-endian/network order).
func (b *Buffer) WriteLongBE(v uint64) {
	b.grow(8)
	b.data = append(b.data,
		byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// WriteFloat writes a 32-bit float (little-endian).
func (b *Buffer) WriteFloat(v float32) {
	b.WriteInt(math.Float32bits(v))
}

// WriteFloatBE writes a 32-bit float (big-endian/network order).
func (b *Buffer) WriteFloatBE(v float32) {
	b.WriteIntBE(math.Float32bits(v))
}

// WriteBytes writes raw bytes.
func (b *Buffer) WriteBytes(data []byte) {
	b.grow(len(data))
	b.data = append(b.data, data...)
}

// WriteAscii writes an ASCII string with 2-byte length prefix.
func (b *Buffer) WriteAscii(s string) {
	b.WriteShort(uint16(len(s)))
	b.WriteBytes([]byte(s))
}

// WriteUnicode writes a Unicode string with 4-byte length prefix (UTF-16LE).
func (b *Buffer) WriteUnicode(s string) {
	runes := []rune(s)
	encoded := utf16.Encode(runes)
	b.WriteInt(uint32(len(encoded)))
	for _, u := range encoded {
		b.WriteShort(u)
	}
}

// WriteAt writes a byte at a specific position without changing buffer length.
func (b *Buffer) WriteByteAt(pos int, v byte) error {
	if pos < 0 || pos >= len(b.data) {
		return ErrBufferOverflow
	}
	b.data[pos] = v
	return nil
}

// WriteShortAt writes a 16-bit value at a specific position (little-endian).
func (b *Buffer) WriteShortAt(pos int, v uint16) error {
	if pos < 0 || pos+2 > len(b.data) {
		return ErrBufferOverflow
	}
	b.data[pos] = byte(v)
	b.data[pos+1] = byte(v >> 8)
	return nil
}

// WriteIntAt writes a 32-bit value at a specific position (little-endian).
func (b *Buffer) WriteIntAt(pos int, v uint32) error {
	if pos < 0 || pos+4 > len(b.data) {
		return ErrBufferOverflow
	}
	b.data[pos] = byte(v)
	b.data[pos+1] = byte(v >> 8)
	b.data[pos+2] = byte(v >> 16)
	b.data[pos+3] = byte(v >> 24)
	return nil
}

// --- Read Methods ---

// ReadByte reads a single byte.
func (b *Buffer) ReadByte() (byte, error) {
	if b.offset >= len(b.data) {
		return 0, ErrBufferUnderflow
	}
	v := b.data[b.offset]
	b.offset++
	return v, nil
}

// ReadShort reads a 16-bit unsigned integer (little-endian).
func (b *Buffer) ReadShort() (uint16, error) {
	if b.offset+2 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	v := binary.LittleEndian.Uint16(b.data[b.offset:])
	b.offset += 2
	return v, nil
}

// ReadShortBE reads a 16-bit unsigned integer (big-endian/network order).
func (b *Buffer) ReadShortBE() (uint16, error) {
	if b.offset+2 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	v := binary.BigEndian.Uint16(b.data[b.offset:])
	b.offset += 2
	return v, nil
}

// ReadInt reads a 32-bit unsigned integer (little-endian).
func (b *Buffer) ReadInt() (uint32, error) {
	if b.offset+4 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	v := binary.LittleEndian.Uint32(b.data[b.offset:])
	b.offset += 4
	return v, nil
}

// ReadIntBE reads a 32-bit unsigned integer (big-endian/network order).
func (b *Buffer) ReadIntBE() (uint32, error) {
	if b.offset+4 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	v := binary.BigEndian.Uint32(b.data[b.offset:])
	b.offset += 4
	return v, nil
}

// ReadLong reads a 64-bit unsigned integer (little-endian).
func (b *Buffer) ReadLong() (uint64, error) {
	if b.offset+8 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	v := binary.LittleEndian.Uint64(b.data[b.offset:])
	b.offset += 8
	return v, nil
}

// ReadLongBE reads a 64-bit unsigned integer (big-endian/network order).
func (b *Buffer) ReadLongBE() (uint64, error) {
	if b.offset+8 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	v := binary.BigEndian.Uint64(b.data[b.offset:])
	b.offset += 8
	return v, nil
}

// ReadFloat reads a 32-bit float (little-endian).
func (b *Buffer) ReadFloat() (float32, error) {
	v, err := b.ReadInt()
	if err != nil {
		return 0, err
	}
	return math.Float32frombits(v), nil
}

// ReadFloatBE reads a 32-bit float (big-endian/network order).
func (b *Buffer) ReadFloatBE() (float32, error) {
	v, err := b.ReadIntBE()
	if err != nil {
		return 0, err
	}
	return math.Float32frombits(v), nil
}

// ReadBytes reads n bytes.
func (b *Buffer) ReadBytes(n int) ([]byte, error) {
	if b.offset+n > len(b.data) {
		return nil, ErrBufferUnderflow
	}
	v := make([]byte, n)
	copy(v, b.data[b.offset:b.offset+n])
	b.offset += n
	return v, nil
}

// ReadAscii reads an ASCII string with 2-byte length prefix.
func (b *Buffer) ReadAscii() (string, error) {
	length, err := b.ReadShort()
	if err != nil {
		return "", err
	}
	data, err := b.ReadBytes(int(length))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ReadUnicode reads a Unicode string with 4-byte length prefix (UTF-16LE).
func (b *Buffer) ReadUnicode() (string, error) {
	length, err := b.ReadInt()
	if err != nil {
		return "", err
	}
	if b.offset+int(length)*2 > len(b.data) {
		return "", ErrBufferUnderflow
	}
	encoded := make([]uint16, length)
	for i := uint32(0); i < length; i++ {
		v, err := b.ReadShort()
		if err != nil {
			return "", err
		}
		encoded[i] = v
	}
	runes := utf16.Decode(encoded)
	return string(runes), nil
}

// PeekByte reads a byte without advancing offset.
func (b *Buffer) PeekByte() (byte, error) {
	if b.offset >= len(b.data) {
		return 0, ErrBufferUnderflow
	}
	return b.data[b.offset], nil
}

// PeekShort reads a 16-bit value without advancing offset (little-endian).
func (b *Buffer) PeekShort() (uint16, error) {
	if b.offset+2 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	return binary.LittleEndian.Uint16(b.data[b.offset:]), nil
}

// PeekShortBE reads a 16-bit value without advancing offset (big-endian).
func (b *Buffer) PeekShortBE() (uint16, error) {
	if b.offset+2 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	return binary.BigEndian.Uint16(b.data[b.offset:]), nil
}

// PeekInt reads a 32-bit value without advancing offset (little-endian).
func (b *Buffer) PeekInt() (uint32, error) {
	if b.offset+4 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	return binary.LittleEndian.Uint32(b.data[b.offset:]), nil
}

// ByteAt reads a byte at a specific position without changing offset.
func (b *Buffer) ByteAt(pos int) (byte, error) {
	if pos < 0 || pos >= len(b.data) {
		return 0, ErrBufferUnderflow
	}
	return b.data[pos], nil
}

// ShortAt reads a 16-bit value at a specific position (little-endian).
func (b *Buffer) ShortAt(pos int) (uint16, error) {
	if pos < 0 || pos+2 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	return binary.LittleEndian.Uint16(b.data[pos:]), nil
}

// IntAt reads a 32-bit value at a specific position (little-endian).
func (b *Buffer) IntAt(pos int) (uint32, error) {
	if pos < 0 || pos+4 > len(b.data) {
		return 0, ErrBufferUnderflow
	}
	return binary.LittleEndian.Uint32(b.data[pos:]), nil
}

// Truncate removes the last n bytes from the buffer.
func (b *Buffer) Truncate(n int) {
	if n >= len(b.data) {
		b.data = b.data[:0]
	} else {
		b.data = b.data[:len(b.data)-n]
	}
	if b.offset > len(b.data) {
		b.offset = len(b.data)
	}
}

// SetSize sets the buffer size, padding with zeros if needed.
func (b *Buffer) SetSize(size int) {
	if size <= cap(b.data) {
		if size > len(b.data) {
			// Zero-fill the new bytes
			oldLen := len(b.data)
			b.data = b.data[:size]
			for i := oldLen; i < size; i++ {
				b.data[i] = 0
			}
		} else {
			b.data = b.data[:size]
		}
	} else {
		newData := make([]byte, size)
		copy(newData, b.data)
		b.data = newData
	}
}
