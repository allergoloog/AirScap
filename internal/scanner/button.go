package scanner

import (
	"context"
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
