package vens

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestParseHostID(t *testing.T) {
	id, err := ParseHostID(" 0123456789abcdef ")
	if err != nil {
		t.Fatal(err)
	}
	want := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	if id != want {
		t.Fatalf("got %x, want %x", id, want)
	}
	for _, bad := range []string{"", "0123", "0123456789abcdeg", "0123456789abcdef00"} {
		if _, err := ParseHostID(bad); err == nil {
			t.Errorf("ParseHostID(%q) accepted", bad)
		}
	}
}

func TestReserveRequestVENSUnchanged(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic); resetSSNRReserve() })
	setProtocolMagic(Magic)
	SetHostID([8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	SetReserveMode(3)

	p := MarshalReserveRequest([8]byte{}, "192.168.1.10", 55265, "x", time.Now())
	if got := binary.BigEndian.Uint32(p[32:36]); got != 0x00040500 {
		t.Errorf("offset 32 = %08x, want 00040500", got)
	}
	if got := binary.BigEndian.Uint32(p[36:40]); got != 1 {
		t.Errorf("mode = %d, want 1", got)
	}
	if !bytes.Equal(p[108:116], make([]byte, 8)) {
		t.Errorf("host ID sent to VENS scanner: %x", p[108:116])
	}
}

func TestReserveRequestSSNR(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic); resetSSNRReserve() })
	setProtocolMagic(MagicSSNR)
	host := [8]byte{0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18}
	SetHostID(host)

	p := MarshalReserveRequest([8]byte{}, "192.168.1.10", 55265, "x", time.Now())
	if len(p) != 384 {
		t.Fatalf("len = %d", len(p))
	}
	if string(p[4:8]) != "ssNR" {
		t.Errorf("magic = %q", p[4:8])
	}
	if got := binary.BigEndian.Uint32(p[32:36]); got != 0x01000500 {
		t.Errorf("offset 32 = %08x, want 01000500", got)
	}
	if got := binary.BigEndian.Uint32(p[36:40]); got != 0 {
		t.Errorf("default mode = %d, want 0", got)
	}
	if !bytes.Equal(p[108:116], host[:]) {
		t.Errorf("host ID = %x, want %x", p[108:116], host)
	}
	if got := binary.BigEndian.Uint32(p[116:120]); got != 0xFFFF8170 {
		t.Errorf("offset 116 = %08x", got)
	}

	SetReserveMode(5)
	p = MarshalReserveRequest([8]byte{}, "192.168.1.10", 55265, "x", time.Now())
	if got := binary.BigEndian.Uint32(p[36:40]); got != 5 {
		t.Errorf("mode = %d, want 5", got)
	}
}
