package decoder

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Definitions holds loaded packet and command definitions.
type Definitions struct {
	// PacketFunctions maps CRC hash to packet name (from packetfunctions.txt)
	PacketFunctions map[uint32]string

	// Commands maps command name to CRC hash (from commands.txt)
	Commands map[string]uint32

	// CommandsByHash maps CRC hash to command name (reverse lookup)
	CommandsByHash map[uint32]string

	// ObjectControllers maps opcode to message type (from objectcontrollers.txt)
	ObjectControllers map[uint32]string
}

// NewDefinitions creates an empty definitions container.
func NewDefinitions() *Definitions {
	return &Definitions{
		PacketFunctions:   make(map[uint32]string),
		Commands:          make(map[string]uint32),
		CommandsByHash:    make(map[uint32]string),
		ObjectControllers: make(map[uint32]string),
	}
}

// LoadDefinitions loads all definition files from a directory.
func LoadDefinitions(dir string) (*Definitions, error) {
	defs := NewDefinitions()

	// Load packet functions
	if err := defs.LoadPacketFunctions(dir + "/packetfunctions.txt"); err != nil {
		// Non-fatal, continue with empty
		fmt.Printf("Warning: could not load packetfunctions.txt: %v\n", err)
	}

	// Load commands
	if err := defs.LoadCommands(dir + "/commands.txt"); err != nil {
		fmt.Printf("Warning: could not load commands.txt: %v\n", err)
	}

	// Load object controllers
	if err := defs.LoadObjectControllers(dir + "/objectcontrollers.txt"); err != nil {
		fmt.Printf("Warning: could not load objectcontrollers.txt: %v\n", err)
	}

	return defs, nil
}

// LoadPacketFunctions loads packet functions from packetfunctions.txt.
// Format: {CRC}, {PacketName}
// Example: 9CA80F98, AbortTradeMessage
func (d *Definitions) LoadPacketFunctions(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Handle arrow format from cat -n: "1→9CA80F98, AbortTradeMessage"
		if idx := strings.Index(line, "→"); idx != -1 {
			line = strings.TrimSpace(line[idx+len("→"):])
		}

		// Parse "CRC, Name" format
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			continue
		}

		crcStr := strings.TrimSpace(parts[0])
		name := strings.TrimSpace(parts[1])

		// Parse CRC as hex
		crc, err := strconv.ParseUint(crcStr, 16, 32)
		if err != nil {
			continue
		}

		d.PacketFunctions[uint32(crc)] = name
	}

	return scanner.Err()
}

// LoadCommands loads commands from commands.txt.
// Format: {CommandName};{CRC}
// Example: Aborthyperspace;F258A016
func (d *Definitions) LoadCommands(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Handle arrow format
		if idx := strings.Index(line, "→"); idx != -1 {
			line = strings.TrimSpace(line[idx+len("→"):])
		}

		// Parse "Name;CRC" format
		parts := strings.SplitN(line, ";", 2)
		if len(parts) != 2 {
			continue
		}

		name := strings.TrimSpace(parts[0])
		crcStr := strings.TrimSpace(parts[1])

		// Parse CRC as hex
		crc, err := strconv.ParseUint(crcStr, 16, 32)
		if err != nil {
			continue
		}

		d.Commands[name] = uint32(crc)
		d.CommandsByHash[uint32(crc)] = name
	}

	return scanner.Err()
}

// LoadObjectControllers loads object controllers from objectcontrollers.txt.
// Format: {HexOpcode};{MessageType}
// Example: 00000071;DataTransform
func (d *Definitions) LoadObjectControllers(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Handle arrow format
		if idx := strings.Index(line, "→"); idx != -1 {
			line = strings.TrimSpace(line[idx+len("→"):])
		}

		// Parse "Opcode;Type" format
		parts := strings.SplitN(line, ";", 2)
		if len(parts) != 2 {
			continue
		}

		opcodeStr := strings.TrimSpace(parts[0])
		msgType := strings.TrimSpace(parts[1])

		// Parse opcode as hex
		opcode, err := strconv.ParseUint(opcodeStr, 16, 32)
		if err != nil {
			continue
		}

		d.ObjectControllers[uint32(opcode)] = msgType
	}

	return scanner.Err()
}

// GetPacketName returns the packet name for a CRC, or a hex string if unknown.
func (d *Definitions) GetPacketName(crc uint32) string {
	if name, ok := d.PacketFunctions[crc]; ok {
		return name
	}
	return fmt.Sprintf("0x%08X", crc)
}

// GetCommandName returns the command name for a CRC, or a hex string if unknown.
func (d *Definitions) GetCommandName(crc uint32) string {
	if name, ok := d.CommandsByHash[crc]; ok {
		return name
	}
	return fmt.Sprintf("0x%08X", crc)
}

// GetObjectControllerType returns the object controller type for an opcode.
func (d *Definitions) GetObjectControllerType(opcode uint32) string {
	if msgType, ok := d.ObjectControllers[opcode]; ok {
		return msgType
	}
	return fmt.Sprintf("0x%08X", opcode)
}

// Stats returns statistics about loaded definitions.
func (d *Definitions) Stats() DefinitionStats {
	return DefinitionStats{
		PacketFunctions:   len(d.PacketFunctions),
		Commands:          len(d.Commands),
		ObjectControllers: len(d.ObjectControllers),
	}
}

// DefinitionStats holds counts of loaded definitions.
type DefinitionStats struct {
	PacketFunctions   int
	Commands          int
	ObjectControllers int
}
