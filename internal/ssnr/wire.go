// Package ssnr talks to ScanSnap scanners that use the "ssNR" Wi-Fi protocol
// (ScanSnap iX1500). It is separate from package vens, which handles the
// older "VENS" protocol of the iX500.
//
// The command sequences follow ScanSnack (github.com/elte0/scansnack,
// MIT License, Copyright (c) the ScanSnack authors), which documented and
// tested them against a real iX1500. This is an independent Go
// implementation; see docs/ix1500-onderzoek.md §10 and §11.
package ssnr

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// Magic is the protocol tag at offset 4 of every TCP frame.
const Magic = "ssNR"

const (
	clientHeaderLen = 32
	serverHeaderLen = 16
	maxFrameLen     = 64 << 20
)

// ErrProtocol marks a malformed or unexpected frame.
var ErrProtocol = errors.New("ssnr: protocol error")

// clientFrame builds a client-to-scanner frame:
// u32 length | "ssNR" | u32 command | u32 0 | 6 B MAC | u16 0 | 4 B extra | u32 0 | body.
func clientFrame(command uint32, mac [6]byte, body []byte, extra [4]byte) []byte {
	f := make([]byte, clientHeaderLen+len(body))
	binary.BigEndian.PutUint32(f[0:], uint32(len(f)))
	copy(f[4:8], Magic)
	binary.BigEndian.PutUint32(f[8:], command)
	copy(f[16:22], mac[:])
	copy(f[24:28], extra[:])
	copy(f[clientHeaderLen:], body)
	return f
}

// readFrame reads one length-prefixed frame and checks the magic.
func readFrame(r io.Reader) ([]byte, error) { return readFrameQuiet(r, false) }

// readFrameQuiet is readFrame without the debug trace when quiet is set
// (C2 polling would otherwise log four lines a second).
func readFrameQuiet(r io.Reader, quiet bool) ([]byte, error) {
	head := make([]byte, 8)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head)
	if string(head[4:8]) != Magic {
		return nil, fmt.Errorf("%w: bad magic %q", ErrProtocol, head[4:8])
	}
	if n < 8 || n > maxFrameLen {
		return nil, fmt.Errorf("%w: bad frame length %d", ErrProtocol, n)
	}
	f := make([]byte, n)
	copy(f, head)
	if _, err := io.ReadFull(r, f[8:]); err != nil {
		return nil, err
	}
	if !quiet {
		trace("<-", f)
	}
	return f, nil
}

func u32(b []byte, off int) uint32 {
	if len(b) < off+4 {
		return 0
	}
	return binary.BigEndian.Uint32(b[off:])
}

// trace logs a frame as hex at debug level, shortened.
func trace(dir string, f []byte) {
	if !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	h := hex.EncodeToString(f)
	if len(h) > 200 {
		h = h[:200] + "…"
	}
	slog.Debug("ssnr "+dir, "bytes", len(f), "hex", h)
}
