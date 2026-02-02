package capture

import (
	"net"
	"time"
)

// Direction indicates packet direction.
type Direction int

const (
	// DirectionUnknown indicates unknown direction.
	DirectionUnknown Direction = iota
	// DirectionInbound indicates packet from server to client.
	DirectionInbound
	// DirectionOutbound indicates packet from client to server.
	DirectionOutbound
)

func (d Direction) String() string {
	switch d {
	case DirectionInbound:
		return "IN"
	case DirectionOutbound:
		return "OUT"
	default:
		return "???"
	}
}

// CapturedPacket represents a captured network packet.
type CapturedPacket struct {
	// Timestamp when the packet was captured
	Timestamp time.Time

	// Source IP and port
	SrcIP   net.IP
	SrcPort uint16

	// Destination IP and port
	DstIP   net.IP
	DstPort uint16

	// UDP payload data
	Data []byte

	// Detected direction
	Direction Direction
}

// PacketSource is the interface for packet capture sources.
type PacketSource interface {
	// Packets returns a channel of captured packets.
	Packets() <-chan CapturedPacket

	// Close stops the packet capture.
	Close() error

	// Stats returns capture statistics.
	Stats() CaptureStats
}

// CaptureStats holds capture statistics.
type CaptureStats struct {
	PacketsReceived uint64
	PacketsDropped  uint64
	BytesReceived   uint64
}

// Config holds capture configuration.
type Config struct {
	// Interface name for live capture (empty for pcap file)
	Interface string

	// PcapFile path for offline capture (empty for live)
	PcapFile string

	// Ports to monitor
	Ports []uint16

	// SnapLen is the maximum bytes to capture per packet
	SnapLen int

	// Promiscuous mode for live capture
	Promiscuous bool

	// Timeout for live capture
	Timeout time.Duration

	// BufferSize for live capture (in bytes)
	BufferSize int

	// ServerIPs are known server IPs to help determine direction
	ServerIPs []net.IP

	// ServerPorts are known server ports (default: 44453, 44463)
	ServerPorts []uint16
}

// DefaultConfig returns a default capture configuration.
func DefaultConfig() Config {
	return Config{
		Ports:       []uint16{44453, 44463},
		SnapLen:     65535,
		Promiscuous: true,
		Timeout:     time.Millisecond * 100,
		BufferSize:  1024 * 1024 * 2, // 2MB
		ServerPorts: []uint16{44453, 44463},
	}
}

// BuildBPFFilter builds a BPF filter string for the given ports.
func BuildBPFFilter(ports []uint16) string {
	if len(ports) == 0 {
		return "udp"
	}

	filter := "udp and ("
	for i, port := range ports {
		if i > 0 {
			filter += " or "
		}
		filter += "port " + portToString(port)
	}
	filter += ")"
	return filter
}

func portToString(port uint16) string {
	// Simple port to string conversion
	if port == 0 {
		return "0"
	}
	result := ""
	for port > 0 {
		result = string(rune('0'+port%10)) + result
		port /= 10
	}
	return result
}

// DetermineDirection determines packet direction based on ports and known server IPs.
func DetermineDirection(pkt *CapturedPacket, cfg Config) Direction {
	// Check if source port is a server port
	for _, serverPort := range cfg.ServerPorts {
		if pkt.SrcPort == serverPort {
			return DirectionInbound // Server -> Client
		}
		if pkt.DstPort == serverPort {
			return DirectionOutbound // Client -> Server
		}
	}

	// Check known server IPs
	for _, serverIP := range cfg.ServerIPs {
		if pkt.SrcIP.Equal(serverIP) {
			return DirectionInbound
		}
		if pkt.DstIP.Equal(serverIP) {
			return DirectionOutbound
		}
	}

	return DirectionUnknown
}
