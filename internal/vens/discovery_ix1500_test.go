package vens

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Discovery reply of a ScanSnap iX1500 (firmware 0W00), captured with
// tcpdump; serial, MAC and IP anonymised. It uses the "ssNR" magic and is
// 144 bytes long instead of 132.
func TestParseDeviceInfoIX1500(t *testing.T) {
	data, err := hex.DecodeString(strings.Join([]string{
		"73734e52000000000100003000000000c0a801320000cfe20000cfe3020000a1",
		"b2c30000000000016958313530302d4131314131323334353600000000000000",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"00000000000000005363616e536e6170206958313530302000000000ffffffff",
		"ffffffff413131413132333435360000",
	}, ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 144 {
		t.Fatalf("fixture is %d bytes, want 144", len(data))
	}
	info, err := ParseDeviceInfo(data)
	if err != nil {
		t.Fatalf("ParseDeviceInfo: %v", err)
	}
	want := DeviceInfo{
		Format:      "ssNR",
		DeviceIP:    "192.168.1.50",
		DataPort:    53218,
		ControlPort: 53219,
		MAC:         info.MAC,
		Serial:      "iX1500-A11A123456",
		Name:        "ScanSnap iX1500",
		State:       1,
	}
	if *info != want {
		t.Fatalf("got  %+v\nwant %+v", *info, want)
	}
	if !strings.EqualFold(strings.ReplaceAll(info.MAC, ":", ""), "020000a1b2c3") {
		t.Errorf("MAC = %q", info.MAC)
	}
	if info.Paired {
		t.Error("Paired = true, want false")
	}
	if got := PasswordFromSerial(info.Serial); got != "3456" {
		t.Errorf("default password = %q, want 3456", got)
	}
}

func TestParseDeviceInfoRejectsUnknownMagic(t *testing.T) {
	data := make([]byte, 144)
	copy(data, "ABCD")
	if _, err := ParseDeviceInfo(data); err == nil {
		t.Fatal("expected error for unknown magic")
	}
}
