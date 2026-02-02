package capture

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// PcapCapture reads packets from a pcap file.
type PcapCapture struct {
	handle   *pcap.Handle
	config   Config
	packets  chan CapturedPacket
	done     chan struct{}
	stats    CaptureStats
	closed   atomic.Bool

	// Playback control
	realtime bool
	speed    float64 // Playback speed multiplier (1.0 = realtime)
}

// PcapOption is a functional option for PcapCapture.
type PcapOption func(*PcapCapture)

// WithRealtime enables realtime playback (respects packet timestamps).
func WithRealtime(enabled bool) PcapOption {
	return func(pc *PcapCapture) {
		pc.realtime = enabled
	}
}

// WithSpeed sets the playback speed multiplier.
func WithSpeed(speed float64) PcapOption {
	return func(pc *PcapCapture) {
		pc.speed = speed
	}
}

// NewPcapCapture creates a new pcap file reader.
func NewPcapCapture(cfg Config, opts ...PcapOption) (*PcapCapture, error) {
	if cfg.PcapFile == "" {
		return nil, fmt.Errorf("pcap file path required")
	}

	// Open the pcap file
	handle, err := pcap.OpenOffline(cfg.PcapFile)
	if err != nil {
		return nil, fmt.Errorf("failed to open pcap file %s: %w", cfg.PcapFile, err)
	}

	// Set BPF filter if ports specified
	if len(cfg.Ports) > 0 {
		filter := BuildBPFFilter(cfg.Ports)
		if err := handle.SetBPFFilter(filter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("failed to set BPF filter: %w", err)
		}
	}

	pc := &PcapCapture{
		handle:   handle,
		config:   cfg,
		packets:  make(chan CapturedPacket, 1000),
		done:     make(chan struct{}),
		realtime: false,
		speed:    1.0,
	}

	// Apply options
	for _, opt := range opts {
		opt(pc)
	}

	// Start reading goroutine
	go pc.readLoop()

	return pc, nil
}

// readLoop reads packets from the pcap file and sends them to the channel.
func (pc *PcapCapture) readLoop() {
	defer close(pc.packets)

	packetSource := gopacket.NewPacketSource(pc.handle, pc.handle.LinkType())
	packetSource.NoCopy = true

	var lastTimestamp time.Time
	var lastRealTime time.Time

	for {
		select {
		case <-pc.done:
			return
		default:
		}

		packet, err := packetSource.NextPacket()
		if err != nil {
			// End of file or error
			return
		}
		if packet == nil {
			continue
		}

		captured := pc.processPacket(packet)
		if captured == nil {
			continue
		}

		// Handle realtime playback
		if pc.realtime && !lastTimestamp.IsZero() {
			packetDelta := captured.Timestamp.Sub(lastTimestamp)
			if packetDelta > 0 {
				sleepDuration := time.Duration(float64(packetDelta) / pc.speed)
				elapsed := time.Since(lastRealTime)
				if sleepDuration > elapsed {
					select {
					case <-pc.done:
						return
					case <-time.After(sleepDuration - elapsed):
					}
				}
			}
		}
		lastTimestamp = captured.Timestamp
		lastRealTime = time.Now()

		atomic.AddUint64(&pc.stats.PacketsReceived, 1)
		atomic.AddUint64(&pc.stats.BytesReceived, uint64(len(captured.Data)))

		select {
		case pc.packets <- *captured:
		case <-pc.done:
			return
		}
	}
}

// processPacket extracts relevant information from a captured packet.
func (pc *PcapCapture) processPacket(packet gopacket.Packet) *CapturedPacket {
	// Get UDP layer
	udpLayer := packet.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		return nil
	}
	udp, ok := udpLayer.(*layers.UDP)
	if !ok {
		return nil
	}

	// Get IP layer (IPv4 or IPv6)
	var srcIP, dstIP []byte

	if ipv4Layer := packet.Layer(layers.LayerTypeIPv4); ipv4Layer != nil {
		ipv4, ok := ipv4Layer.(*layers.IPv4)
		if ok {
			srcIP = ipv4.SrcIP
			dstIP = ipv4.DstIP
		}
	} else if ipv6Layer := packet.Layer(layers.LayerTypeIPv6); ipv6Layer != nil {
		ipv6, ok := ipv6Layer.(*layers.IPv6)
		if ok {
			srcIP = ipv6.SrcIP
			dstIP = ipv6.DstIP
		}
	}

	if srcIP == nil || dstIP == nil {
		return nil
	}

	captured := &CapturedPacket{
		Timestamp: packet.Metadata().Timestamp,
		SrcIP:     srcIP,
		SrcPort:   uint16(udp.SrcPort),
		DstIP:     dstIP,
		DstPort:   uint16(udp.DstPort),
		Data:      udp.Payload,
	}

	// Determine direction
	captured.Direction = DetermineDirection(captured, pc.config)

	return captured
}

// Packets returns the channel of captured packets.
func (pc *PcapCapture) Packets() <-chan CapturedPacket {
	return pc.packets
}

// Close stops reading and releases resources.
func (pc *PcapCapture) Close() error {
	if pc.closed.Swap(true) {
		return nil // Already closed
	}

	close(pc.done)
	pc.handle.Close()
	return nil
}

// Stats returns capture statistics.
func (pc *PcapCapture) Stats() CaptureStats {
	return CaptureStats{
		PacketsReceived: atomic.LoadUint64(&pc.stats.PacketsReceived),
		PacketsDropped:  atomic.LoadUint64(&pc.stats.PacketsDropped),
		BytesReceived:   atomic.LoadUint64(&pc.stats.BytesReceived),
	}
}
