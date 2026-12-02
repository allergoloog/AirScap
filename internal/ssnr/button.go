package ssnr

import (
	"encoding/binary"
	"net"
)

// Notification is the 48-byte UDP datagram the scanner sends to the
// selected host's port when "Scan" is pressed on the touch panel. It is sent
// three times with the same counter.
type Notification struct {
	Counter   byte
	ScannerIP net.IP
	MAC       net.HardwareAddr
}

// ParseNotification parses a panel "Scan" notification: u32 length 0x30 |
// "ssNR" | u32 1 | u32 0 | counter at 16 | scanner IP at 20 | MAC at 24.
func ParseNotification(b []byte) (Notification, bool) {
	if len(b) < 48 || string(b[4:8]) != Magic || binary.BigEndian.Uint32(b[8:]) != 1 {
		return Notification{}, false
	}
	return Notification{
		Counter:   b[16],
		ScannerIP: net.IP(append([]byte(nil), b[20:24]...)),
		MAC:       net.HardwareAddr(append([]byte(nil), b[24:30]...)),
	}, true
}
