package vens

import (
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"testing"
)

// RELEASE (action 1) as ScanSnap Home sends it to an iX1500 right before
// RESERVE, from the capture of 30 November 2026 (token anonymised).
const sshReleaseHex = "0000002073734e5200000012000000000200000000010000" + "0000000100000000"

// Register must send the same 32 bytes as ScanSnap Home once the welcome
// packet announced ssNR, and report a non-zero status as an error.
func TestRegisterMatchesScanSnapHome(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic) })
	want, _ := hex.DecodeString(sshReleaseHex)
	var token [8]byte
	copy(token[:], want[16:24])

	for _, status := range []uint32{0, 0xfffffff9} {
		setProtocolMagic(Magic)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan []byte, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			conn.Write(welcomeWith("ssNR"))
			req := make([]byte, 32)
			if _, err := io.ReadFull(conn, req); err != nil {
				return
			}
			got <- req
			ack := make([]byte, 16)
			binary.BigEndian.PutUint32(ack[0:], 16)
			copy(ack[4:], "ssNR")
			binary.BigEndian.PutUint32(ack[8:], status)
			conn.Write(ack)
		}()
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		err = NewControlSession("127.0.0.1", uint16(port)).Register(token)
		ln.Close()
		if req := <-got; hex.EncodeToString(req) != sshReleaseHex {
			t.Errorf("request %x, want %s", req, sshReleaseHex)
		}
		if (err != nil) != (status != 0) {
			t.Errorf("status %#x: err = %v", status, err)
		}
	}
}
