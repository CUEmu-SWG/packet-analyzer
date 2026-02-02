package logger

import (
	"fmt"
	"os"
	"sync"
	"time"

	"1sudo/packet-analyzer/internal/capture"
	"1sudo/packet-analyzer/internal/decoder"
)

// Logger writes packet information to a log file.
type Logger struct {
	file     *os.File
	mu       sync.Mutex
	enabled  bool
	verbose  bool
}

// NewLogger creates a new logger.
func NewLogger(filename string, verbose bool) (*Logger, error) {
	if filename == "" {
		return &Logger{enabled: false}, nil
	}

	file, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file: %w", err)
	}

	l := &Logger{
		file:    file,
		enabled: true,
		verbose: verbose,
	}

	// Write header
	l.writeHeader()

	return l, nil
}

// writeHeader writes a session header to the log.
func (l *Logger) writeHeader() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return
	}

	fmt.Fprintf(l.file, "\n")
	fmt.Fprintf(l.file, "================================================================================\n")
	fmt.Fprintf(l.file, "SWG Packet Analyzer - Session Started: %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintf(l.file, "================================================================================\n")
	fmt.Fprintf(l.file, "\n")
}

// Log logs a packet.
func (l *Logger) Log(pkt *decoder.GamePacket) {
	if !l.enabled || l.file == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	// Format: timestamp [DIR] Session=SEED Seq=SEQ PacketName
	dir := "OUT"
	if pkt.Direction == capture.DirectionInbound {
		dir = "IN "
	}

	// Basic log line
	timestamp := pkt.Timestamp.Format("2006-01-02 15:04:05.000")
	var seedStr string
	if pkt.Session != nil {
		stats := pkt.Session.GetStats()
		if stats.Established {
			seedStr = fmt.Sprintf("Seed=%08X ", stats.CRCSeed)
		}
	}

	seqStr := ""
	if pkt.Sequence > 0 {
		seqStr = fmt.Sprintf("Seq=%04X ", pkt.Sequence)
	}

	fmt.Fprintf(l.file, "%s [%s] %s%s%s\n",
		timestamp,
		dir,
		seedStr,
		seqStr,
		pkt.Summary(),
	)

	// Verbose: additional details
	if l.verbose {
		l.logVerbose(pkt)
	}
}

// logVerbose writes verbose packet details.
func (l *Logger) logVerbose(pkt *decoder.GamePacket) {
	// SOE layer
	fmt.Fprintf(l.file, "  SOE: %s (0x%04X)\n", pkt.SOEName, pkt.SOEOpcode)

	// Game layer
	if pkt.GameOpcode != 0 {
		fmt.Fprintf(l.file, "  Game: %s (0x%08X)\n", pkt.OpcodeName, pkt.GameOpcode)
	}

	// ObjectController
	if pkt.IsObjectController {
		fmt.Fprintf(l.file, "  OC: %s (0x%08X) ObjectID=%016X\n",
			pkt.OCMTypeName, pkt.OCMHeader2, pkt.ObjectID)
	}

	// Hex dump (first 64 bytes)
	if len(pkt.RawData) > 0 {
		fmt.Fprintf(l.file, "  Hex: %s\n", hexDump(pkt.RawData, 64))
	}

	fmt.Fprintf(l.file, "\n")
}

// LogRaw logs a raw message.
func (l *Logger) LogRaw(msg string) {
	if !l.enabled || l.file == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	fmt.Fprintf(l.file, "%s %s\n", timestamp, msg)
}

// LogSession logs session establishment.
func (l *Logger) LogSession(seedHex uint32, clientIP string, clientPort uint16) {
	if !l.enabled || l.file == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	fmt.Fprintf(l.file, "%s [SESSION] Established - Seed=%08X Client=%s:%d\n",
		timestamp, seedHex, clientIP, clientPort)
}

// Close closes the log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		fmt.Fprintf(l.file, "\n")
		fmt.Fprintf(l.file, "================================================================================\n")
		fmt.Fprintf(l.file, "Session Ended: %s\n", time.Now().Format(time.RFC3339))
		fmt.Fprintf(l.file, "================================================================================\n")
		return l.file.Close()
	}
	return nil
}

// SetEnabled enables or disables logging.
func (l *Logger) SetEnabled(enabled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.enabled = enabled
}

// SetVerbose sets verbose mode.
func (l *Logger) SetVerbose(verbose bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.verbose = verbose
}

// hexDump returns a hex string of data (limited to maxLen bytes).
func hexDump(data []byte, maxLen int) string {
	if len(data) > maxLen {
		data = data[:maxLen]
	}

	result := ""
	for i, b := range data {
		if i > 0 {
			result += " "
		}
		result += hexByte(b)
	}

	if len(data) == maxLen && maxLen < len(data) {
		result += "..."
	}

	return result
}

func hexByte(b byte) string {
	const hex = "0123456789ABCDEF"
	return string(hex[b>>4]) + string(hex[b&0x0F])
}

// GenerateLogFilename generates a timestamped log filename.
func GenerateLogFilename(prefix string) string {
	timestamp := time.Now().Format("20060102-150405")
	return fmt.Sprintf("%s-%s.log", prefix, timestamp)
}
