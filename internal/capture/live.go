package capture

import (
	"fmt"
	"sync/atomic"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// LiveCapture captures packets from a live network interface.
type LiveCapture struct {
	handle   *pcap.Handle
	config   Config
	packets  chan CapturedPacket
	done     chan struct{}
	stats    CaptureStats
	closed   atomic.Bool
}

// NewLiveCapture creates a new live packet capture.
func NewLiveCapture(cfg Config) (*LiveCapture, error) {
	if cfg.Interface == "" {
		return nil, fmt.Errorf("interface name required for live capture")
	}

	// Open the device
	handle, err := pcap.OpenLive(
		cfg.Interface,
		int32(cfg.SnapLen),
		cfg.Promiscuous,
		cfg.Timeout,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to open interface %s: %w", cfg.Interface, err)
	}

	// Set buffer size if specified
	if cfg.BufferSize > 0 {
		if err := handle.SetBPFFilter(BuildBPFFilter(cfg.Ports)); err != nil {
			handle.Close()
			return nil, fmt.Errorf("failed to set BPF filter: %w", err)
		}
	}

	// Set BPF filter
	filter := BuildBPFFilter(cfg.Ports)
	if err := handle.SetBPFFilter(filter); err != nil {
		handle.Close()
		return nil, fmt.Errorf("failed to set BPF filter: %w", err)
	}

	lc := &LiveCapture{
		handle:  handle,
		config:  cfg,
		packets: make(chan CapturedPacket, 1000),
		done:    make(chan struct{}),
	}

	// Start capture goroutine
	go lc.captureLoop()

	return lc, nil
}

// captureLoop reads packets from the handle and sends them to the channel.
func (lc *LiveCapture) captureLoop() {
	defer close(lc.packets)

	packetSource := gopacket.NewPacketSource(lc.handle, lc.handle.LinkType())
	packetSource.NoCopy = true

	for {
		select {
		case <-lc.done:
			return
		case packet, ok := <-packetSource.Packets():
			if !ok {
				return
			}
			if packet == nil {
				continue
			}

			captured := lc.processPacket(packet)
			if captured != nil {
				atomic.AddUint64(&lc.stats.PacketsReceived, 1)
				atomic.AddUint64(&lc.stats.BytesReceived, uint64(len(captured.Data)))

				select {
				case lc.packets <- *captured:
				default:
					// Channel full, drop packet
					atomic.AddUint64(&lc.stats.PacketsDropped, 1)
				}
			}
		}
	}
}

// processPacket extracts relevant information from a captured packet.
func (lc *LiveCapture) processPacket(packet gopacket.Packet) *CapturedPacket {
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
	captured.Direction = DetermineDirection(captured, lc.config)

	return captured
}

// Packets returns the channel of captured packets.
func (lc *LiveCapture) Packets() <-chan CapturedPacket {
	return lc.packets
}

// Close stops the capture and releases resources.
func (lc *LiveCapture) Close() error {
	if lc.closed.Swap(true) {
		return nil // Already closed
	}

	close(lc.done)
	lc.handle.Close()
	return nil
}

// Stats returns capture statistics.
func (lc *LiveCapture) Stats() CaptureStats {
	return CaptureStats{
		PacketsReceived: atomic.LoadUint64(&lc.stats.PacketsReceived),
		PacketsDropped:  atomic.LoadUint64(&lc.stats.PacketsDropped),
		BytesReceived:   atomic.LoadUint64(&lc.stats.BytesReceived),
	}
}

// ListInterfaces returns a list of available network interfaces.
func ListInterfaces() ([]pcap.Interface, error) {
	return pcap.FindAllDevs()
}
