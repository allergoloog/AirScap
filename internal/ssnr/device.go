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

	// AllowClaim lets Connect add this host as a user when it is not one
	// yet. That WRITES TO THE SCANNER; only set it on the user's request.
	AllowClaim bool
	// Borrowed marks an identity taken from ScanSnap Home. It is a user by
	// definition, so the user-list check only logs; RESERVE decides.
	Borrowed bool
	// Backup receives the scanner's user list before a claim changes it.
	Backup func([]byte)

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
	if err := d.checkUser(); err != nil {
		return err
	}
	s, err := OpenSession(ctx, d.ctl)
	if err != nil {
		return err
	}
	d.sess = s
	return nil
}

var (
	// ErrNotAUser: this host is not a user on the scanner (and claiming is off).
	ErrNotAUser = errors.New("this host is not a user on the scanner")
	// ErrOtherUserSelected: the touch panel has another user selected. Only
	// read-only commands were sent; it is safe to check again later.
	ErrOtherUserSelected = errors.New("another user is selected on the scanner's touch panel")
	// ErrClaimFailed: adding this host as a user failed after pairing mode
	// was entered. Do not repeat automatically.
	ErrClaimFailed = errors.New("adding this host as a user failed")
)

// checkUser reads the user list (0x13, 0x0100: read-only) before a session
// is opened, adds this host as a user if allowed, and checks the panel
// selection, so that RESERVE is only sent when it can succeed.
func (d *Device) checkUser() error {
	if _, err := d.ctl.DeviceName(); err != nil {
		return fmt.Errorf("device name: %w", err)
	}
	users, err := d.ctl.GetUsers()
	if err != nil {
		return fmt.Errorf("read users: %w", err)
	}
	match := users.HostIDMatch(d.ctl.Ident)
	slog.Info("iX1500 user list", "users", len(users.ConnUser.Users), "host_id_match", match, "panel_selection", users.ConnUser.Select != nil, "borrowed", d.Borrowed)
	if d.Borrowed {
		return nil
	}
	// An empty user list (seen on a scanner used by ScanSnap Home for
	// Windows in single mode: the reply has profiles but no users and no
	// panel selection) accepts RESERVE for any host ID. No user is needed,
	// so nothing is written.
	if len(users.ConnUser.Users) == 0 {
		slog.Info("iX1500: the scanner has no registered users; connecting without adding one")
		// The profiles then belong to the single-mode user. Announcing that
		// user ID lets the touch panel scan to this host (with our own ID
		// the panel sent only 0x10 notices and the scanner dropped the
		// connection). Runtime only; the identity file is not changed.
		if owner := profileOwner(users.Profiles); owner != "" && !strings.EqualFold(owner, d.ctl.Ident.UserID) {
			slog.Info("iX1500: using the user ID that owns the scanner's profiles", "profiles", len(users.Profiles))
			d.ctl.Ident.UserID = owner
		}
		return nil
	}
	if !users.IsUser(d.ctl.Ident) {
		if !d.AllowClaim {
			return ErrNotAUser
		}
		hostIP, err := LocalIPFor(d.ctl.IP)
		if err != nil {
			return err
		}
		if err := d.ctl.Claim(hostIP, d.Backup); err != nil {
			return fmt.Errorf("%w: %w", ErrClaimFailed, err)
		}
		return fmt.Errorf("%w: select %q there", ErrOtherUserSelected, d.ctl.Ident.Name)
	}
	if is, ok := users.SelectedIs(d.ctl.Ident); ok && !is {
		return fmt.Errorf("%w: select %q there", ErrOtherUserSelected, d.ctl.Ident.Name)
	}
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
		// Unregister, so the scanner frees the session now instead of after
		// its time-out (about 90 s). Seen live: after a container restart the
		// old session's time-out also killed the new session. 0x12 is the
		// command that ends pairing mode; panelbeater uses it to unregister.
		d.ctl.Cmd12()
		slog.Info("iX1500: session closed and unregistered")
	}
}

// PickProfile chooses the profile to select before a scan: one of our own
// user, else one for our host address, else the first.
// profileOwner returns the user ID that owns most profiles, or "".
func profileOwner(profiles []Profile) string {
	count := map[string]int{}
	best := ""
	for _, p := range profiles {
		if p.UserID == "" {
			continue
		}
		count[p.UserID]++
		if count[p.UserID] > count[best] {
			best = p.UserID
		}
	}
	return best
}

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
	defer sess.Ch.StartPolling(PollInterval)
	return RunScan(sess.Ch, s, onSheet)
}
