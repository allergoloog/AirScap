package vens

import (
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
)

// Settings for the RESERVE request on ssNR scanners (iX1500 and newer).
// They are ignored while the scanner speaks VENS, so the iX500 path is
// unchanged. See docs/ix1500-onderzoek.md §8.3.

const (
	// interface version ScanSnap Home sends to ssNR scanners
	ifVersionSSNR uint16 = 0x0100
	// interface version AirScap has always sent (iX500)
	ifVersionVENS uint16 = 0x0004
	// reserve mode ScanSnap Home uses for a normal reservation
	defaultReserveModeSSNR uint32 = 0
)

var ssnrReserve struct {
	sync.RWMutex
	hostID     [8]byte
	mode       uint32
	modeSet    bool
	noPassword bool
}

// ParseHostID parses the 8-byte host ID as ScanSnap Home stores it:
// 16 hex characters ("SingleModeID" in the registry). Bytes follow the
// order of the text.
func ParseHostID(s string) ([8]byte, error) {
	var id [8]byte
	s = strings.TrimSpace(s)
	if len(s) != 16 {
		return id, fmt.Errorf("host ID must be 16 hex characters, got %d", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return id, fmt.Errorf("host ID is not hex: %w", err)
	}
	copy(id[:], b)
	return id, nil
}

// SetHostID sets the host ID sent in RESERVE to ssNR scanners.
func SetHostID(id [8]byte) {
	ssnrReserve.Lock()
	ssnrReserve.hostID = id
	ssnrReserve.Unlock()
}

// SetReserveMode overrides the reserve mode sent to ssNR scanners
// (default 0, as ScanSnap Home does).
func SetReserveMode(mode uint32) {
	ssnrReserve.Lock()
	ssnrReserve.mode = mode
	ssnrReserve.modeSet = true
	ssnrReserve.Unlock()
}

// SetReserveNoPassword makes RESERVE to ssNR scanners say that no password
// is set: flag 0 at offset 40 and no identity at offset 52. ScanSnap Home
// does this for an iX1500 without a Wi-Fi password.
func SetReserveNoPassword(v bool) {
	ssnrReserve.Lock()
	ssnrReserve.noPassword = v
	ssnrReserve.Unlock()
}

func ssnrReserveNoPassword() bool {
	ssnrReserve.RLock()
	defer ssnrReserve.RUnlock()
	return ssnrReserve.noPassword
}

func ssnrReserveSettings() (hostID [8]byte, mode uint32) {
	ssnrReserve.RLock()
	defer ssnrReserve.RUnlock()
	mode = defaultReserveModeSSNR
	if ssnrReserve.modeSet {
		mode = ssnrReserve.mode
	}
	return ssnrReserve.hostID, mode
}

func resetSSNRReserve() {
	ssnrReserve.Lock()
	ssnrReserve.hostID = [8]byte{}
	ssnrReserve.mode = 0
	ssnrReserve.modeSet = false
	ssnrReserve.noPassword = false
	ssnrReserve.Unlock()
}
