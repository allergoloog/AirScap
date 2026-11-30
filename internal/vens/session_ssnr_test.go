package vens

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
)

// The RESERVE request must use the magic announced in the welcome packet of
// the same connection, also on the very first connection.
func TestConfigureUsesMagicFromWelcome(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic); resetSSNRReserve() })
	setProtocolMagic(Magic)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write(welcomeWith("ssNR"))
		req := make([]byte, 384)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		got <- req
		resp := make([]byte, 20)
		binary.BigEndian.PutUint32(resp[0:], 20)
		copy(resp[4:], "ssNR")
		conn.Write(resp)
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	ok, err := NewControlSession("127.0.0.1", uint16(port)).Configure([8]byte{}, "127.0.0.1", 55265, "x")
	if err != nil || !ok {
		t.Fatalf("Configure = %v, %v", ok, err)
	}
	req := <-got
	if string(req[4:8]) != "ssNR" {
		t.Errorf("request magic = %q, want ssNR", req[4:8])
	}
	if v := binary.BigEndian.Uint16(req[32:34]); v != 0x0100 {
		t.Errorf("interface version = %04x, want 0100", v)
	}
}
