package ssnr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Device is an iX1500 at a fixed address with a persistent session, like
// ScanSnap Home keeps it while running.
type Device struct {
	ctl *Control

	mu       sync.Mutex
	sess     *Session
	scanning bool
}

// NewDevice returns a Device for the scanner at ip.
func NewDevice(ip string, ident Identity) *Device {
	return &Device{ctl: NewControl(ip, ident)}
}

// Identity returns the host identity in use.
func (d *Device) Identity() Identity { return d.ctl.Ident }

// Connect opens a session unless a live one exists.
func (d *Device) Connect(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess != nil && d.sess.Ch.Polling() {
		return nil
	}
	if d.sess != nil {
		d.sess.Close()
		d.sess = nil
	}
	s, err := OpenSession(ctx, d.ctl)
	if err != nil {
		return err
	}
	d.sess = s
	return nil
}

// Online reports whether the session is up (C2 polling answers, or a scan runs).
func (d *Device) Online() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sess != nil && (d.scanning || d.sess.Ch.Polling())
}

// Status returns the last C2 data, or nil.
func (d *Device) Status() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess == nil {
		return nil
	}
	return d.sess.Ch.LastStatus()
}

// Close ends the session.
func (d *Device) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess != nil {
		d.sess.Close()
		d.sess = nil
	}
}

// PickProfile chooses the profile to select before a scan: one of our own
// user, else one for our host address, else the first.
func PickProfile(profiles []Profile, userID, hostIP string) (Profile, error) {
	if len(profiles) == 0 {
		return Profile{}, errors.New("the scanner has no profiles for the selected user")
	}
	for _, p := range profiles {
		if strings.EqualFold(p.UserID, userID) {
			return p, nil
		}
	}
	for _, p := range profiles {
		if p.HostAddress == hostIP {
			return p, nil
		}
	}
	return profiles[0], nil
}

// Scan selects a profile and scans all sheets in the feeder, like ScanSnap
// Home: users (0x0100) → select profile (0x0610) → stop C2 → D5…D6 → resume C2.
func (d *Device) Scan(s Settings, onSheet func(Sheet) error) error {
	d.mu.Lock()
	sess := d.sess
	if sess == nil || !sess.Ch.Polling() {
		d.mu.Unlock()
		return errors.New("scanner not connected")
	}
	if d.scanning {
		d.mu.Unlock()
		return errors.New("a scan is already running")
	}
	d.scanning = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.scanning = false
		d.mu.Unlock()
	}()

	sess.Lock.Lock()
	defer sess.Lock.Unlock()

	users, err := d.ctl.GetUsers()
	if err != nil {
		return fmt.Errorf("read profiles: %w", err)
	}
	p, err := PickProfile(users.Profiles, d.ctl.Ident.UserID, sess.HostIP())
	if err != nil {
		return err
	}
	slog.Info("iX1500 selecting profile", "profile", p.ProfName, "own", strings.EqualFold(p.UserID, d.ctl.Ident.UserID))
	if err := d.ctl.SelectProfile(p.ProfID); err != nil {
		return fmt.Errorf("select profile: %w", err)
	}
	if !sess.Ch.StopPolling(3 * time.Second) {
		return errors.New("scanner does not answer C2")
	}
	defer sess.Ch.StartPolling(pollInterval)
	return RunScan(sess.Ch, s, onSheet)
}
