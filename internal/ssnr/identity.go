package ssnr

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// DefaultHostPort is the UDP port the scanner sends panel "Scan" notifications to.
const DefaultHostPort = 55265

// Identity is how this host presents itself to the scanner. The scanner
// keeps a list of users (computers) by host ID; the one selected on the
// touch panel is the only host allowed to connect.
type Identity struct {
	Name     string  // user name shown on the touch panel (max. 30 characters)
	HostID   [8]byte // "SingleModeID" in ScanSnap Home
	UserID   string  // 32 hex characters, upper case ("current_user_id")
	MAC      [6]byte // used in every frame header
	HostPort uint16
}

// HostIDHex returns the host ID as 16 lower-case hex characters.
func (id Identity) HostIDHex() string { return hex.EncodeToString(id.HostID[:]) }

// ParseHostID parses 16 hex characters, as stored in ScanSnap Home's
// registry value SingleModeID. Bytes follow the order of the text.
func ParseHostID(s string) ([8]byte, error) {
	var id [8]byte
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 8 {
		return id, fmt.Errorf("host ID must be 16 hex characters")
	}
	copy(id[:], b)
	return id, nil
}

// ParseUserID checks a user ID (32 hex characters, a GUID without dashes).
// The case is kept: the scanner may compare it as text, and ScanSnap Home
// sends it as stored in its registry.
func ParseUserID(s string) (string, error) {
	s = strings.ReplaceAll(strings.Trim(strings.TrimSpace(s), "{}"), "-", "")
	if b, err := hex.DecodeString(s); err != nil || len(b) != 16 {
		return "", fmt.Errorf("user ID must be 32 hex characters")
	}
	return s, nil
}

type identityFile struct {
	Name     string `json:"name"`
	HostID   string `json:"host_id"`
	UserID   string `json:"user_id"`
	MAC      string `json:"mac"`
	HostPort uint16 `json:"host_port"`
}

// LoadOrCreateIdentity reads the identity from path, or creates a new random
// one there. mac is used for a new identity; if it is all zeros a random
// locally administered address is used.
func LoadOrCreateIdentity(path, name string, mac [6]byte) (Identity, error) {
	if b, err := os.ReadFile(path); err == nil {
		var f identityFile
		if err := json.Unmarshal(b, &f); err != nil {
			return Identity{}, fmt.Errorf("read %s: %w", path, err)
		}
		return f.identity()
	} else if !errors.Is(err, os.ErrNotExist) {
		return Identity{}, err
	}

	id, err := NewIdentity(name, mac)
	if err != nil {
		return Identity{}, err
	}
	b, _ := json.MarshalIndent(identityFile{
		Name: id.Name, HostID: id.HostIDHex(), UserID: id.UserID,
		MAC: hex.EncodeToString(id.MAC[:]), HostPort: id.HostPort,
	}, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return Identity{}, err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return Identity{}, err
	}
	return id, nil
}

// NewIdentity makes a new random identity without saving it. mac is used if
// it is not all zeros; otherwise a random locally administered address.
func NewIdentity(name string, mac [6]byte) (Identity, error) {
	id := Identity{Name: name, HostPort: DefaultHostPort, MAC: mac}
	if _, err := rand.Read(id.HostID[:]); err != nil {
		return Identity{}, err
	}
	u := make([]byte, 16)
	if _, err := rand.Read(u); err != nil {
		return Identity{}, err
	}
	u[6] = u[6]&0x0f | 0x40 // version 4
	u[8] = u[8]&0x3f | 0x80 // variant
	id.UserID = strings.ToUpper(hex.EncodeToString(u))
	if id.MAC == ([6]byte{}) {
		if _, err := rand.Read(id.MAC[:]); err != nil {
			return Identity{}, err
		}
		id.MAC[0] = id.MAC[0]&0xfe | 0x02
	}
	return id, nil
}

func (f identityFile) identity() (Identity, error) {
	hid, err := ParseHostID(f.HostID)
	if err != nil {
		return Identity{}, err
	}
	uid, err := ParseUserID(f.UserID)
	if err != nil {
		return Identity{}, err
	}
	m, err := hex.DecodeString(f.MAC)
	if err != nil || len(m) != 6 {
		return Identity{}, fmt.Errorf("bad MAC in identity file")
	}
	id := Identity{Name: f.Name, HostID: hid, UserID: uid, HostPort: f.HostPort}
	copy(id.MAC[:], m)
	if id.HostPort == 0 {
		id.HostPort = DefaultHostPort
	}
	return id, nil
}

// LocalMAC returns the hardware address of the interface that has the given IPv4 address.
func LocalMAC(ip string) ([6]byte, error) {
	var out [6]byte
	want := net.ParseIP(ip)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out, err
	}
	for _, iface := range ifaces {
		if len(iface.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(want) {
				copy(out[:], iface.HardwareAddr)
				return out, nil
			}
		}
	}
	return out, fmt.Errorf("no interface with address %s", ip)
}

// LocalIPFor returns the local IPv4 address used to reach target.
func LocalIPFor(target string) (string, error) {
	c, err := net.Dial("udp4", net.JoinHostPort(target, "9"))
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String(), nil
}
