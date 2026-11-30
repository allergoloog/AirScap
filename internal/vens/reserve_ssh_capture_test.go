package vens

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// RESERVE that ScanSnap Home for Windows sent to an iX1500 and that the
// scanner accepted (status 0), from a capture made on 30 November 2026.
// Anonymised: token (client MAC + 0000) is 02:00:00:00:00:01 + 0000, host ID
// is 0102030405060708. Client IP 192.168.2.181. All bytes from offset 120 on
// are zero. Fields: version 0x0100, app value 0x1e, mode 5, password flag 0,
// no identity, time 13:32:09 with time zone bias 0x00007080 (+8 h).
const sshReserveHex = "" +
	"0000018073734e52000000110000000002000000000100000000000000000000" +
	"01001e0000000005" + "00000000" + "c0a802b5" + "0000d7e1" +
	"000000000000000000000000000000000000000000000000" +
	"000000000000000000000000000000000000000000000000" +
	"07ea0b1e0d200900" + "0102030405060708" + "00007080"

func sshReserve(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(sshReserveHex)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, make([]byte, 384-len(b))...)
}

// TestReserveMatchesScanSnapHome builds AirScap's RESERVE with the same inputs
// and checks that, with AIRSCAP_RESERVE_PASSWORD=off, it differs from the
// accepted ScanSnap Home packet only in the fields still under test.
func TestReserveMatchesScanSnapHome(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic); resetSSNRReserve() })
	want := sshReserve(t)
	setProtocolMagic(MagicSSNR)
	SetHostID([8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	SetReserveMode(5)
	SetReserveNoPassword(true)

	var token [8]byte
	copy(token[:], want[16:24])
	ts := time.Date(2026, 11, 30, 13, 32, 9, 0, time.UTC)
	got := MarshalReserveRequest(token, "192.168.2.181", 55265, "173131183175", ts)

	// Known remaining differences: app value (34) and time zone (116..119).
	known := map[int]bool{34: true, 116: true, 117: true, 118: true, 119: true}
	var diff []string
	for i := range want {
		if got[i] != want[i] && !known[i] {
			diff = append(diff, hex.EncodeToString([]byte{byte(i)}))
		}
	}
	if len(diff) > 0 {
		t.Fatalf("unexpected differences at offsets 0x%s\ngot  %x\nwant %x", strings.Join(diff, ",0x"), got[:128], want[:128])
	}
	if got[34] != 0x05 || want[34] != 0x1e {
		t.Errorf("app value: got %#x, ScanSnap Home %#x", got[34], want[34])
	}
}

func TestReservePasswordDefault(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic); resetSSNRReserve() })
	for _, m := range [][4]byte{Magic, MagicSSNR} {
		setProtocolMagic(m)
		p := MarshalReserveRequest([8]byte{}, "192.168.1.10", 55265, "123456", time.Now())
		if binary.BigEndian.Uint32(p[40:44]) != 1 || !bytes.HasPrefix(p[52:], []byte("123456")) {
			t.Errorf("%s: password flag/identity missing by default", m[:])
		}
	}
	// The option never affects VENS scanners (iX500).
	SetReserveNoPassword(true)
	setProtocolMagic(Magic)
	p := MarshalReserveRequest([8]byte{}, "192.168.1.10", 55265, "123456", time.Now())
	if binary.BigEndian.Uint32(p[40:44]) != 1 || !bytes.HasPrefix(p[52:], []byte("123456")) {
		t.Error("VENS: password option changed the iX500 request")
	}
}
