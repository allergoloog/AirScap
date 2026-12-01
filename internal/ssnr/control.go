package ssnr

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"time"
)

// ControlPort is the scanner's TCP control channel (one connection per command).
const ControlPort = 53219

// Control commands.
const (
	CmdRegister   = 0x11 // RESERVE: connect (mode 0) or pair (mode 5)
	CmdUnknown12  = 0x12 // meaning unknown; part of the pairing sequence
	CmdDeviceName = 0x13
	CmdState      = 0x30 // meaning of the value unknown
	CmdJSON       = 0x41
)

// Sub-commands of CmdJSON, as 16-bit big-endian values (the same bytes are
// written as 32-bit little-endian 0x0001, 0x1002, ... elsewhere in the docs).
const (
	SubGetUsers      = 0x0100 // users (conn_user) and profiles
	SubSetProfiles   = 0x0110 // write users/profiles; only in pairing mode (WRITES TO THE SCANNER)
	SubAnnounce      = 0x0210 // announce host address and port
	SubSelectProfile = 0x0610 // select a profile; required before every scan
)

// Register modes (RESERVE offset 36).
const (
	ModeConnect = 0
	ModePair    = 5
)

// Status values of RESERVE (offset 8 of the reply).
const (
	StatusOK          = 0
	StatusPairingMode = 0xfffffffc // -4: scanner is still in pairing mode
	StatusNotSelected = 0xfffffff9 // -7: this host is not the user selected on the touch panel
)

var (
	// ErrNotSelected: the touch panel has another user selected (or none).
	ErrNotSelected = errors.New("this computer is not the user selected on the scanner's touch panel")
	// ErrPairingMode: the scanner is stuck in pairing mode; power-cycle it.
	ErrPairingMode = errors.New("scanner is in pairing mode")
)

// RegisterError is a non-zero RESERVE status.
type RegisterError struct{ Status uint32 }

func (e *RegisterError) Error() string {
	return fmt.Sprintf("RESERVE rejected, status %d (0x%08x)", int32(e.Status), e.Status)
}

func (e *RegisterError) Unwrap() error {
	switch e.Status {
	case StatusNotSelected:
		return ErrNotSelected
	case StatusPairingMode:
		return ErrPairingMode
	}
	return nil
}

// Control sends commands on the control channel.
type Control struct {
	IP       string
	Port     int // control channel
	DataPort int // scan channel
	Ident    Identity
	Timeout  time.Duration
}

// NewControl returns a Control for the scanner at ip.
func NewControl(ip string, ident Identity) *Control {
	return &Control{IP: ip, Port: ControlPort, DataPort: DataPort, Ident: ident, Timeout: 10 * time.Second}
}

func (c *Control) call(command uint32, body []byte, extra [4]byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(c.IP, strconv.Itoa(c.Port)), timeout)
	if err != nil {
		return nil, fmt.Errorf("control connect: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	greeting, err := readFrame(conn)
	if err != nil {
		return nil, fmt.Errorf("control greeting: %w", err)
	}
	if len(greeting) != serverHeaderLen {
		return nil, fmt.Errorf("%w: unexpected greeting of %d bytes", ErrProtocol, len(greeting))
	}
	f := clientFrame(command, c.Ident.MAC, body, extra)
	trace(fmt.Sprintf("-> ctl 0x%02x", command), f)
	if _, err := conn.Write(f); err != nil {
		return nil, fmt.Errorf("control send: %w", err)
	}
	resp, err := readFrame(conn)
	if err != nil {
		return nil, fmt.Errorf("control 0x%02x reply: %w", command, err)
	}
	return resp, nil
}

// DeviceName returns the scanner's name (command 0x13).
func (c *Control) DeviceName() (string, error) {
	f, err := c.call(CmdDeviceName, nil, [4]byte{}, c.Timeout)
	if err != nil {
		return "", err
	}
	if len(f) < 16 {
		return "", fmt.Errorf("%w: short 0x13 reply", ErrProtocol)
	}
	name := f[16:min(len(f), 80)]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	return string(name), nil
}

// State sends command 0x30 (meaning of the value unknown).
func (c *Control) State() (uint32, error) {
	f, err := c.call(CmdState, nil, [4]byte{}, c.Timeout)
	if err != nil {
		return 0, err
	}
	return u32(f, 16), nil
}

// Cmd12 sends command 0x12 with extra field 1, as in the pairing sequence.
// The scanner does not always answer; errors are ignored.
func (c *Control) Cmd12() {
	_, _ = c.call(CmdUnknown12, nil, [4]byte{0, 0, 0, 1}, 2*time.Second)
}

// RegisterBody builds the 352-byte RESERVE body (the frame header adds 32
// bytes, so frame offsets are body offsets + 32).
func RegisterBody(id Identity, hostIP net.IP, mode uint32, now time.Time) []byte {
	b := make([]byte, 352)
	copy(b[0:4], []byte{0x01, 0x00, 0x1e, 0x00}) // interface version 0x0100, keep-alive 30
	binary.BigEndian.PutUint32(b[4:], mode)
	// b[8:12] = 0: no password
	copy(b[12:16], hostIP.To4())
	binary.BigEndian.PutUint16(b[18:], id.HostPort)
	binary.BigEndian.PutUint16(b[68:], uint16(now.Year()))
	b[70], b[71], b[72] = byte(now.Month()), byte(now.Day()), byte(now.Hour())
	b[73], b[74] = byte(now.Minute()), byte(now.Second())
	copy(b[76:84], id.HostID[:])
	_, offset := now.Zone()
	binary.BigEndian.PutUint32(b[84:], uint32(int32(-offset)))
	return b
}

// Register sends RESERVE (0x11). A non-zero status is returned as *RegisterError.
func (c *Control) Register(hostIP string, mode uint32) error {
	ip := net.ParseIP(hostIP)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("bad host IP %q", hostIP)
	}
	f, err := c.call(CmdRegister, RegisterBody(c.Ident, ip, mode, time.Now()), [4]byte{}, c.Timeout)
	if err != nil {
		return err
	}
	if st := u32(f, 8); st != StatusOK {
		return &RegisterError{Status: st}
	}
	return nil
}

var jsonKeySep = regexp.MustCompile(`(?m)^(\s*"(?:[^"\\]|\\.)*"): `)

// JSONBody builds a 0x41 body: u32 BE length of the rest | u16 BE sub |
// 10 zero bytes | u32 LE JSON length | JSON. The JSON is formatted like
// ScanSnap Home's (indent 2, `" : "` between key and value).
func JSONBody(sub uint16, payload any) ([]byte, error) {
	var raw []byte
	if payload != nil {
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return nil, err
		}
		raw = jsonKeySep.ReplaceAll(b, []byte(`$1 : `))
	}
	rest := make([]byte, 16+len(raw))
	binary.BigEndian.PutUint16(rest[0:], sub)
	binary.LittleEndian.PutUint32(rest[12:], uint32(len(raw)))
	copy(rest[16:], raw)
	out := make([]byte, 4+len(rest))
	binary.BigEndian.PutUint32(out, uint32(len(rest)))
	copy(out[4:], rest)
	return out, nil
}

// parseJSONReply splits a 0x41 reply: sub-command at offset 20, either JSON
// (length LE at 32, data from 36) or an acknowledgement status at 24.
func parseJSONReply(f []byte) (sub uint16, data []byte, status uint32, err error) {
	if len(f) < 22 {
		return 0, nil, 0, fmt.Errorf("%w: error frame %x", ErrProtocol, f)
	}
	sub = binary.BigEndian.Uint16(f[20:])
	if len(f) < 36 {
		return sub, nil, u32(f, 24), nil
	}
	n := int(binary.LittleEndian.Uint32(f[32:]))
	end := min(36+n, len(f))
	raw := bytes.TrimSpace(f[36:end])
	if len(raw) == 0 || (raw[0] != '{' && raw[0] != '[') {
		return sub, nil, u32(f, 24), nil
	}
	return sub, raw, 0, nil
}

// JSONCall sends a 0x41 sub-command and returns the JSON reply (nil for an
// acknowledgement). A non-zero acknowledgement status is an error.
func (c *Control) JSONCall(sub uint16, payload any) (json.RawMessage, error) {
	body, err := JSONBody(sub, payload)
	if err != nil {
		return nil, err
	}
	f, err := c.call(CmdJSON, body, [4]byte{}, c.Timeout)
	if err != nil {
		return nil, err
	}
	rsub, data, status, err := parseJSONReply(f)
	if err != nil {
		return nil, fmt.Errorf("sub-command 0x%04x: %w", sub, err)
	}
	if rsub != sub {
		return nil, fmt.Errorf("%w: sub-command 0x%04x answered as 0x%04x", ErrProtocol, sub, rsub)
	}
	if data == nil && status != 0 {
		return nil, fmt.Errorf("sub-command 0x%04x rejected, status 0x%08x", sub, status)
	}
	return data, nil
}

// User is an entry of the scanner's user list (one per computer).
type User struct {
	Name   string `json:"name"`
	HostID string `json:"host_id"`
}

// Profile is a scan profile stored on the scanner.
type Profile struct {
	ProfID      string `json:"prof_id"`
	ProfName    string `json:"prof_name"`
	UserID      string `json:"user_id"`
	UserName    string `json:"user_name"`
	HostAddress string `json:"host_address"`
}

// Users is the reply of SubGetUsers.
type Users struct {
	ConnUser struct {
		Users []User `json:"users"`
		// Select is the user chosen on the touch panel. It is missing when
		// no computer is selected there (seen after switching the scanner on).
		Select *struct {
			ID   string `json:"id"` // host ID of the user selected on the panel
			Kind int    `json:"kind"`
		} `json:"select"`
	} `json:"conn_user"`
	Version  int       `json:"version"`
	Profiles []Profile `json:"profiles"`
}

// GetUsers reads the user list and the profiles of the selected user.
func (c *Control) GetUsers() (*Users, error) {
	raw, err := c.JSONCall(SubGetUsers, nil)
	if err != nil {
		return nil, err
	}
	var u Users
	if err := json.Unmarshal(raw, &u); err != nil {
		return nil, fmt.Errorf("users reply: %w", err)
	}
	return &u, nil
}

type announcePayload struct {
	HostAddress   string `json:"host_address"`
	FunctionLevel int    `json:"function_level"`
	CurrentUserID string `json:"current_user_id"`
	HostPort      uint16 `json:"host_port"`
	Version       int    `json:"version"`
}

// Announce tells the scanner where this host can be reached (SubAnnounce).
// ScanSnap Home repeats it about every 10 seconds.
func (c *Control) Announce(hostIP string) error {
	_, err := c.JSONCall(SubAnnounce, announcePayload{
		HostAddress: hostIP, FunctionLevel: 2, CurrentUserID: c.Ident.UserID,
		HostPort: c.Ident.HostPort, Version: 1,
	})
	return err
}

type selectPayload struct {
	Version int    `json:"version"`
	ProfID  string `json:"prof_id"`
}

// SelectProfile selects a profile; the scanner rejects D5 without it.
func (c *Control) SelectProfile(profID string) error {
	_, err := c.JSONCall(SubSelectProfile, selectPayload{Version: 1, ProfID: profID})
	return err
}

// Connect runs ScanSnap Home's start-up sequence on the control channel for
// a scanner this host is already a user of: 0x13, users, announce, RESERVE
// in connect mode. It returns the users reply for diagnostics.
func (c *Control) Connect(hostIP string) (*Users, error) {
	if _, err := c.DeviceName(); err != nil {
		return nil, fmt.Errorf("device name: %w", err)
	}
	users, err := c.GetUsers()
	if err != nil {
		return nil, fmt.Errorf("read users: %w", err)
	}
	if err := c.Announce(hostIP); err != nil {
		return users, fmt.Errorf("announce: %w", err)
	}
	if err := c.Register(hostIP, ModeConnect); err != nil {
		return users, err
	}
	return users, nil
}
