package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"1sudo/packet-analyzer/internal/capture"
	"1sudo/packet-analyzer/internal/decoder"
	"1sudo/packet-analyzer/internal/logger"
	"1sudo/packet-analyzer/internal/session"
	"1sudo/packet-analyzer/internal/tui"
)

const (
	defaultDefinitionsDir = "/home/zac/Downloads/SWGPacketAnalyzer"
	defaultLogPrefix      = "swg-packets"
)

func main() {
	// Command line flags
	interfaceName := flag.String("i", "", "Network interface for live capture")
	pcapFile := flag.String("r", "", "PCAP file to read")
	definitionsDir := flag.String("d", defaultDefinitionsDir, "Directory containing packet definitions")
	logFile := flag.String("l", "", "Log file (empty for auto-generated, 'none' to disable)")
	verbose := flag.Bool("v", false, "Verbose logging")
	listInterfaces := flag.Bool("list", false, "List available network interfaces")
	port1 := flag.Int("p1", 44453, "First port to monitor")
	port2 := flag.Int("p2", 44463, "Second port to monitor")
	realtime := flag.Bool("realtime", false, "Playback pcap file in realtime")
	speed := flag.Float64("speed", 1.0, "Playback speed multiplier (with -realtime)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "SWG Packet Analyzer - Network packet analyzer for Star Wars Galaxies\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  %s                   Interactive interface selection\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -i <interface>    Live capture from network interface\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -r <file.pcap>    Read from pcap file\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -list             List available interfaces\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s                             # Interactive interface selection\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -i eth0                     # Capture from eth0\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -r capture.pcap             # Read from pcap file\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -r capture.pcap -realtime   # Playback in realtime\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -i eth0 -l none             # Capture without logging\n", os.Args[0])
	}

	flag.Parse()

	// List interfaces
	if *listInterfaces {
		interfaces, err := capture.ListInterfaces()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error listing interfaces: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Available network interfaces:")
		for _, iface := range interfaces {
			fmt.Printf("  %s", iface.Name)
			if iface.Description != "" {
				fmt.Printf(" (%s)", iface.Description)
			}
			if len(iface.Addresses) > 0 {
				var addrs []string
				for _, addr := range iface.Addresses {
					addrs = append(addrs, addr.IP.String())
				}
				fmt.Printf(" [%s]", strings.Join(addrs, ", "))
			}
			fmt.Println()
		}
		return
	}

	// If no interface or pcap file specified, show interactive selector
	if *interfaceName == "" && *pcapFile == "" {
		selectedInterface, err := tui.SelectInterface()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error selecting interface: %v\n", err)
			os.Exit(1)
		}
		if selectedInterface == "" {
			// User cancelled
			fmt.Println("No interface selected. Exiting.")
			os.Exit(0)
		}
		*interfaceName = selectedInterface
		fmt.Printf("Selected interface: %s\n", selectedInterface)
	}

	// Load definitions
	fmt.Println("Loading packet definitions...")
	defs, err := decoder.LoadDefinitions(*definitionsDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Error loading definitions: %v\n", err)
	}
	stats := defs.Stats()
	fmt.Printf("Loaded %d packet functions, %d commands, %d object controllers\n",
		stats.PacketFunctions, stats.Commands, stats.ObjectControllers)

	// Setup logging
	var log *logger.Logger
	if *logFile != "none" {
		logFilename := *logFile
		if logFilename == "" {
			logFilename = logger.GenerateLogFilename(defaultLogPrefix)
		}
		log, err = logger.NewLogger(logFilename, *verbose)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: Could not create log file: %v\n", err)
		} else {
			fmt.Printf("Logging to: %s\n", logFilename)
			defer log.Close()
		}
	}

	// Setup capture
	cfg := capture.DefaultConfig()
	cfg.Ports = []uint16{uint16(*port1), uint16(*port2)}
	cfg.Interface = *interfaceName
	cfg.PcapFile = *pcapFile

	var source capture.PacketSource
	if *pcapFile != "" {
		fmt.Printf("Reading from pcap file: %s\n", *pcapFile)
		var opts []capture.PcapOption
		if *realtime {
			opts = append(opts, capture.WithRealtime(true))
			opts = append(opts, capture.WithSpeed(*speed))
		}
		source, err = capture.NewPcapCapture(cfg, opts...)
	} else {
		fmt.Printf("Starting live capture on interface: %s\n", *interfaceName)
		fmt.Printf("Monitoring ports: %d, %d\n", *port1, *port2)
		source, err = capture.NewLiveCapture(cfg)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error starting capture: %v\n", err)
		os.Exit(1)
	}
	defer source.Close()

	// Setup processor
	processor := decoder.NewProcessor(defs, cfg.Ports)

	// Setup session callbacks for logging
	if log != nil {
		processor.Tracker().OnSessionEstablished(func(sess *session.Session) {
			stats := sess.GetStats()
			log.LogSession(stats.CRCSeed, sess.Key.ClientIP, sess.Key.ClientPort)
		})
	}

	// Create packet channel for TUI
	packetChan := make(chan *decoder.GamePacket, 1000)

	// Start packet processing goroutine
	go func() {
		defer close(packetChan)
		for pkt := range source.Packets() {
			result := processor.Process(pkt)
			if result.Error != nil {
				continue
			}
			if result.Packet != nil {
				// Log packet
				if log != nil {
					log.Log(result.Packet)
				}
				// Send to TUI
				select {
				case packetChan <- result.Packet:
				default:
					// Channel full, skip
				}
			}
		}
	}()

	// Setup signal handling for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		fmt.Println("\nShutting down...")
		source.Close()
	}()

	// Run TUI
	fmt.Println("Starting TUI...")
	if err := tui.Run(packetChan, processor.Tracker()); err != nil {
		fmt.Fprintf(os.Stderr, "Error running TUI: %v\n", err)
		os.Exit(1)
	}

	// Print final stats
	captureStats := source.Stats()
	fmt.Printf("\nCapture statistics:\n")
	fmt.Printf("  Packets received: %d\n", captureStats.PacketsReceived)
	fmt.Printf("  Packets dropped: %d\n", captureStats.PacketsDropped)
	fmt.Printf("  Bytes received: %d\n", captureStats.BytesReceived)
	fmt.Printf("  Sessions tracked: %d\n", processor.Tracker().SessionCount())
}
