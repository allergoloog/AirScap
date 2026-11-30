package vens

import (
	"context"
	"log/slog"
	"net"
	"time"
)

// Heartbeat sends periodic UDP heartbeat packets to keep the session alive.
type Heartbeat struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// StartHeartbeat begins sending heartbeat packets every interval to the scanner.
// Cancel the returned Heartbeat to stop.
func StartHeartbeat(ctx context.Context, scannerIP string, token [8]byte, interval time.Duration) (*Heartbeat, error) {
	localIP := GetLocalIP(scannerIP)
	return startHeartbeat(ctx, scannerIP, MarshalDiscoveryVENS(localIP, token, ClientDiscoveryPort, true), interval)
}

// StartHeartbeatSSNR is StartHeartbeat with the ssNR packet ScanSnap Home
// sends to the iX1500 after RESERVE (offset 4 = 1, version 0x0100).
func StartHeartbeatSSNR(ctx context.Context, scannerIP string, token [8]byte, interval time.Duration) (*Heartbeat, error) {
	localIP := GetLocalIP(scannerIP)
	return startHeartbeat(ctx, scannerIP, MarshalHeartbeatSSNR(localIP, token, ClientDiscoveryPort), interval)
}

func startHeartbeat(ctx context.Context, scannerIP string, packet []byte, interval time.Duration) (*Heartbeat, error) {
	if interval == 0 {
		interval = 500 * time.Millisecond
	}
	addr := &net.UDPAddr{IP: net.ParseIP(scannerIP), Port: DiscoveryPort}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		defer close(done)
		defer conn.Close()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		slog.Debug("heartbeat started", "scanner", scannerIP, "interval", interval)
		for {
			conn.WriteToUDP(packet, addr)
			select {
			case <-ctx.Done():
				slog.Debug("heartbeat stopped")
				return
			case <-ticker.C:
			}
		}
	}()

	return &Heartbeat{cancel: cancel, done: done}, nil
}

// Stop stops the heartbeat.
func (h *Heartbeat) Stop() {
	h.cancel()
	<-h.done
}
