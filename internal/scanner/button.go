package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/mzyy94/airscap/internal/ssnr"
	"github.com/mzyy94/airscap/internal/vens"
)

// ButtonListener listens for scanner button press events on UDP:55265.
type ButtonListener struct {
	conn     *net.UDPConn
	callback func()
	done     chan struct{}

	lastSSNR   *byte // counter of the last iX1500 panel request
	lastSSNRAt time.Time

	allowFrom func() string // scanner IP; packets from elsewhere are dropped
}

// AllowFrom makes the listener accept notifications only from the IP that
// host returns (the scanner). Anyone on the network can send UDP to port
// 55265; without this check they could start scans.
func (b *ButtonListener) AllowFrom(host func() string) { b.allowFrom = host }

// senderAllowed reports whether a packet from remote may be handled.
func senderAllowed(remote *net.UDPAddr, want string) bool {
	if want == "" {
		return true // scanner address not known (yet)
	}
	if remote == nil {
		return false
	}
	if ip := net.ParseIP(want); ip != nil {
		return remote.IP.Equal(ip)
	}
	// A host name (AIRSCAP_SCANNER_IP may hold one): compare its addresses.
	ips, err := net.LookupIP(want)
	if err != nil {
		return false
	}
	for _, ip := range ips {
		if remote.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// NewButtonListener creates a ButtonListener that calls callback on button press.
func NewButtonListener(callback func()) *ButtonListener {
	return &ButtonListener{callback: callback}
}

// Start begins listening for button press events. Blocks until ctx is cancelled.
func (b *ButtonListener) Start(ctx context.Context) error {
	addr := &net.UDPAddr{Port: int(vens.ClientNotifyPort)}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return fmt.Errorf("listen UDP:%d: %w", vens.ClientNotifyPort, err)
	}
	b.conn = conn
	b.done = make(chan struct{})
	slog.Info("button listener started", "port", vens.ClientNotifyPort)

	go b.loop(ctx)
	return nil
}

// Stop closes the listener and waits for the goroutine to exit.
func (b *ButtonListener) Stop() {
	if b.conn != nil {
		b.conn.Close()
	}
	if b.done != nil {
		<-b.done
	}
}

func (b *ButtonListener) loop(ctx context.Context) {
	defer close(b.done)
	buf := make([]byte, 256)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, remote, err := b.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Debug("button listener read error", "err", err)
			continue
		}
		if b.allowFrom != nil && !senderAllowed(remote, b.allowFrom()) {
			slog.Warn("ignoring scanner notification from an unexpected address", "remote", remote, "scanner", b.allowFrom())
			continue
		}

		// iX1500: "Scan" on the touch panel arrives three times with the same counter.
		if note, ok := ssnr.ParseNotification(buf[:n]); ok {
			if b.lastSSNR != nil && *b.lastSSNR == note.Counter && time.Since(b.lastSSNRAt) < 10*time.Second {
				continue
			}
			c := note.Counter
			b.lastSSNR, b.lastSSNRAt = &c, time.Now()
			slog.Info("touch panel scan request received", "counter", note.Counter, "remote", remote)
			if b.callback != nil {
				b.callback()
			}
			continue
		}

		// Other ssNR notices (0x10, 0x11) are status, not a button press;
		// 0x11 arrives for example when a host enters pairing mode.
		if n >= 12 && string(buf[4:8]) == ssnr.Magic {
			slog.Debug("ignoring ssNR notice", "command", binary.BigEndian.Uint32(buf[8:12]), "remote", remote)
			continue
		}

		eventType, eventData, err := vens.ParseEventNotification(buf[:n])
		if err != nil {
			slog.Debug("ignoring non-VENS packet", "remote", remote, "err", err)
			continue
		}

		slog.Info("scanner event received", "type", eventType, "data", eventData, "remote", remote)
		if b.callback != nil {
			b.callback()
		}
	}
}
