package ssnr

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"
)

const (
	discoveryPort    = 52217
	heartbeatSrcPort = 55264 // ScanSnap Home's source port; falls back to any port
	heartbeatFlag    = 0x1000
	announceEvery    = 10 * time.Second
)

// PollInterval and HeartbeatInterval set how often an open session asks
// the scanner's status (C2) and sends the UDP heartbeat. ScanSnap Home
// uses 250 ms and 500 ms; AirScap uses less, for less traffic all day
// long (to be confirmed live that the scanner keeps the session). Keep
// both well under the 30 s keep-alive announced when connecting. Set
// before connecting.
var (
	PollInterval      = 2 * time.Second
	HeartbeatInterval = 10 * time.Second
)

// Probe builds a 32-byte discovery/heartbeat probe:
// tag | u32 seq | host IP | host MAC | u32 0 | u16 reply port | u16 flag | 6 B 0.
func Probe(tag string, seq uint32, hostIP net.IP, mac [6]byte, port uint16, flag uint16) []byte {
	b := make([]byte, 32)
	copy(b[0:4], tag)
	binary.BigEndian.PutUint32(b[4:], seq)
	copy(b[8:12], hostIP.To4())
	copy(b[12:18], mac[:])
	binary.BigEndian.PutUint16(b[22:], port)
	binary.BigEndian.PutUint16(b[24:], flag)
	return b
}

// Session is an open connection like ScanSnap Home keeps it: a scan channel
// with C2 polling, a UDP heartbeat, and the host announcement every 10 s.
type Session struct {
	ctl    *Control
	ip     string
	hostIP string
	Users  *Users // users reply from connecting (diagnostics)

	Ch *Channel

	// Lock pauses the announcer; hold it while selecting a profile and scanning.
	Lock sync.Mutex

	stop chan struct{}
	wg   sync.WaitGroup
	hb   *net.UDPConn
}

// OpenSession connects like ScanSnap Home at start-up:
//  1. scan channel A: INQUIRY, VPD f0, E7, C2, then C2 polling;
//  2. control channel: 0x13, users, announce, RESERVE (connect mode);
//  3. close A, open scan channel B with C2 only, then polling;
//  4. UDP heartbeat and announcer.
func OpenSession(ctx context.Context, ctl *Control) (*Session, error) {
	ip := ctl.IP
	hostIP, err := LocalIPFor(ip)
	if err != nil {
		return nil, err
	}
	s := &Session{ctl: ctl, ip: ip, hostIP: hostIP, stop: make(chan struct{})}

	a, err := OpenChannel(ip, ctl.DataPort, ctl.Ident.MAC)
	if err != nil {
		return nil, err
	}
	if err := a.OpenSession(); err != nil {
		a.Close()
		return nil, fmt.Errorf("scan channel init: %w", err)
	}
	logSelected("before connect", a.LastStatus(), ctl.Ident)
	a.StartPolling(PollInterval)
	users, err := ctl.Connect(hostIP)
	a.Close()
	s.Users = users
	logUsers(users, ctl.Ident)
	if err != nil {
		return nil, err
	}

	if !sleepCtx(ctx, 200*time.Millisecond) {
		return nil, ctx.Err()
	}
	b, err := OpenChannel(ip, ctl.DataPort, ctl.Ident.MAC)
	if err != nil {
		return nil, err
	}
	if _, err := b.HardwareStatus(); err != nil {
		b.Close()
		return nil, fmt.Errorf("c2: %w", err)
	}
	logSelected("after connect", b.LastStatus(), ctl.Ident)
	b.StartPolling(PollInterval)
	s.Ch = b
	s.startHeartbeat()
	s.startAnnouncer()
	if !sleepCtx(ctx, time.Second) {
		s.Close()
		return nil, ctx.Err()
	}
	slog.Info("iX1500 session open", "host", hostIP, "user", ctl.Ident.Name)
	return s, nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// SelectedHostID returns C2 bytes 32–39: the host ID of the user selected on
// the touch panel.
func SelectedHostID(c2 []byte) ([8]byte, bool) {
	var id [8]byte
	if len(c2) < 40 {
		return id, false
	}
	copy(id[:], c2[32:40])
	return id, true
}

func logSelected(when string, c2 []byte, ident Identity) {
	sel, ok := SelectedHostID(c2)
	if !ok {
		return
	}
	state := byte(0)
	if len(c2) > 16 {
		state = c2[16]
	}
	slog.Info("iX1500 panel selection", "when", when, "state", fmt.Sprintf("0x%02x", state),
		"selected_is_us", sel == ident.HostID, "selected_set", sel != [8]byte{})
}

func logUsers(u *Users, ident Identity) {
	if u == nil {
		return
	}
	known := false
	for _, x := range u.ConnUser.Users {
		if id, err := ParseHostID(x.HostID); err == nil && id == ident.HostID {
			known = true
		}
	}
	own := 0
	for _, p := range u.Profiles {
		if p.UserID == ident.UserID {
			own++
		}
	}
	slog.Info("iX1500 users and profiles", "users", len(u.ConnUser.Users), "we_are_a_user", known,
		"profiles", len(u.Profiles), "own_profiles", own)
}

func (s *Session) startHeartbeat() {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: heartbeatSrcPort})
	if err != nil {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{})
	}
	if err != nil {
		slog.Warn("iX1500 heartbeat not started", "err", err)
		return
	}
	s.hb = conn
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	probe := Probe(Magic, 1, net.ParseIP(s.hostIP), s.ctl.Ident.MAC, port, heartbeatFlag)
	dst := &net.UDPAddr{IP: net.ParseIP(s.ip), Port: discoveryPort}
	s.wg.Add(2)
	go func() { // sender
		defer s.wg.Done()
		t := time.NewTicker(HeartbeatInterval)
		defer t.Stop()
		for {
			if _, err := conn.WriteToUDP(probe, dst); err != nil {
				return
			}
			select {
			case <-s.stop:
				return
			case <-t.C:
			}
		}
	}()
	go func() { // drain replies
		defer s.wg.Done()
		buf := make([]byte, 2048)
		for {
			if _, _, err := conn.ReadFromUDP(buf); err != nil {
				return
			}
		}
	}()
}

func (s *Session) startAnnouncer() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(announceEvery)
		defer t.Stop()
		failures := 0 // only the first failure in a row is a warning
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				s.Lock.Lock()
				if err := s.ctl.Announce(s.hostIP); err != nil {
					if failures == 0 {
						slog.Warn("iX1500 announce failed", "err", err)
					} else {
						slog.Debug("iX1500 announce failed", "err", err, "in_a_row", failures+1)
					}
					failures++
				} else {
					failures = 0
				}
				s.Lock.Unlock()
			}
		}
	}()
}

// HostIP returns the local address used towards the scanner.
func (s *Session) HostIP() string { return s.hostIP }

// Close stops everything and closes the scan channel.
func (s *Session) Close() {
	select {
	case <-s.stop:
		return
	default:
		close(s.stop)
	}
	if s.hb != nil {
		s.hb.Close()
	}
	if s.Ch != nil {
		s.Ch.Close()
	}
	s.wg.Wait()
}

// FeederEmpty reports C2 data offset 3 bit 7.
func FeederEmpty(c2 []byte) bool { return len(c2) > 3 && c2[3]&0x80 != 0 }
