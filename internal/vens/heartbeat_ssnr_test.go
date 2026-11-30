package vens

import (
	"encoding/hex"
	"testing"
)

// Heartbeat that ScanSnap Home sends to an iX1500 after RESERVE, from the
// capture of 30 November 2026 (token anonymised). The scanner answers with
// 12 bytes "ssNR 8001 0000 ...".
const sshHeartbeatHex = "73734e52" + "00000001" + "c0a802b5" + // magic, heartbeat flag, client IP
	"0200000000010000" + // token
	"0000" + "00ff" + "0100" + "000000000000" // 20, port field, version, rest

// AirScap's ssNR heartbeat must match, except for the port at offset 22
// (ScanSnap Home sends 0x00ff there, AirScap its discovery port).
func TestHeartbeatSSNRMatchesScanSnapHome(t *testing.T) {
	want, err := hex.DecodeString(sshHeartbeatHex)
	if err != nil || len(want) != 32 {
		t.Fatalf("fixture: %v, %d bytes", err, len(want))
	}
	var token [8]byte
	copy(token[:], want[12:20])
	got := MarshalHeartbeatSSNR("192.168.2.181", token, ClientDiscoveryPort)
	for i := range want {
		if i == 22 || i == 23 {
			continue
		}
		if got[i] != want[i] {
			t.Fatalf("offset %d: got %x\nwant %x", i, got, want)
		}
	}
}
