package ssnr

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Scan area as ScanSnap Home sends it, in 1/1200 inch.
const (
	scanWidth1200  = 0x28D0
	scanHeight1200 = 0x44DC
)

// ErrNoPaper is returned when the feeder is empty before the first sheet.
var ErrNoPaper = errors.New("no paper in the feeder")

// Settings for one scan job.
type Settings struct {
	Color  bool // false: gray
	DPI    int  // 150, 300 or 600
	Duplex bool // false: the back side is read but discarded
}

// Sheet is one scanned sheet. Images are JPEG as delivered by the scanner
// (rotated by 180°, with background around the paper).
type Sheet struct {
	Front, Back []byte
	Info        ImageInfo
}

// ImageInfo is the 0x20-byte image info read after a sheet. Observed layout:
// width, max height, width, height (u32 each), dpi x (u32), dpi y (u16).
type ImageInfo struct {
	Width, MaxHeight, Height uint32
	DPIX, DPIY               uint16
}

// verifiedReadLen holds the read lengths of combinations whose parameter
// blocks were checked against captures (ScanSnack).
var verifiedReadLen = map[[2]int]int{{0, 150}: 0x300000, {1, 600}: 0x20000}

func readLen(s Settings) int {
	c := 0
	if s.Color {
		c = 1
	}
	if n, ok := verifiedReadLen[[2]int{c, s.DPI}]; ok {
		return n
	}
	return 0x20000 // unverified for other combinations
}

// WindowBlock is the 32-byte E9 data: dpi x/y, width/height in 1/1200 inch, 0x05.
func WindowBlock(s Settings) []byte {
	b := make([]byte, 32)
	binary.BigEndian.PutUint16(b[0:], uint16(s.DPI))
	binary.BigEndian.PutUint16(b[2:], uint16(s.DPI))
	binary.BigEndian.PutUint32(b[4:], scanWidth1200)
	binary.BigEndian.PutUint32(b[8:], scanHeight1200)
	b[12] = 0x05
	return b
}

var modeTemplate = mustHex("00030101d000c18080808080800000000000000000000000000000000000003000100096009605810500000028d0000044dc04")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// ModeBlock is the 80-byte D4 data: color flag at 13, dpi at 34–37, mode at 40.
// Byte-identical to captures for gray/150 and color/600; other combinations
// are derived (color/300 was accepted live by ScanSnack).
func ModeBlock(s Settings) []byte {
	b := make([]byte, 80)
	copy(b, modeTemplate)
	if s.Color {
		b[13] = 0x80
		b[40] = 0x0a
	} else {
		b[13] = 0x00
		b[40] = 0x05
	}
	binary.BigEndian.PutUint16(b[34:], uint16(s.DPI))
	binary.BigEndian.PutUint16(b[36:], uint16(s.DPI))
	return b
}

func readCDB(side, chunk, length int) []byte {
	b := []byte{0x28, 0, 0, 2, 0, 0, byte(length >> 16), byte(length >> 8), byte(length), 0, byte(side), byte(chunk)}
	if side == 1 {
		b[5] = 0x80
	}
	return b
}

func infoCDB(side int) []byte {
	b := []byte{0x28, 0, 0x80, 0, 0, 0, 0, 0, 0x20, 0, byte(side), 0}
	if side == 1 {
		b[5] = 0x80
	}
	return b
}

func parseImageInfo(d []byte) ImageInfo {
	if len(d) < 22 {
		return ImageInfo{}
	}
	return ImageInfo{
		Width: binary.BigEndian.Uint32(d[0:]), MaxHeight: binary.BigEndian.Uint32(d[4:]),
		Height: binary.BigEndian.Uint32(d[12:]),
		DPIX:   uint16(binary.BigEndian.Uint32(d[16:])), DPIY: binary.BigEndian.Uint16(d[20:]),
	}
}

// readPage reads both sides of one sheet, alternating, until each side ends
// with CHECK CONDITION + EOM. It returns the images and the side that ended last.
func readPage(ch *Channel, n int) ([2][]byte, int, error) {
	var parts [2]bytes.Buffer
	var done [2]bool
	var chunk [2]int
	last := 0
	for !done[0] || !done[1] {
		for side := 0; side < 2; side++ {
			if done[side] {
				continue
			}
			r, err := ch.Command(readCDB(side, chunk[side], n), nil, n)
			if err != nil {
				return [2][]byte{}, 0, err
			}
			if len(r.Data) < 2 || r.Data[0] != byte(side) || r.Data[1] != byte(chunk[side]) {
				return [2][]byte{}, 0, fmt.Errorf("%w: unexpected chunk header for side %d", ErrProtocol, side)
			}
			parts[side].Write(r.Data[2:])
			chunk[side]++
			switch r.Status {
			case 0:
			case CheckCondition:
				s, err := ch.RequestSense()
				if err != nil {
					return [2][]byte{}, 0, err
				}
				if !s.EOM {
					return [2][]byte{}, 0, &ScsiError{Op: 0x28, Status: r.Status, Sense: &s}
				}
				done[side], last = true, side
			default:
				return [2][]byte{}, 0, &ScsiError{Op: 0x28, Status: r.Status}
			}
		}
	}
	return [2][]byte{parts[0].Bytes(), parts[1].Bytes()}, last, nil
}

// RunScan scans all sheets in the feeder on an open scan channel (C2 polling
// must be stopped). It calls onSheet for every sheet. The profile must have
// been selected (SubSelectProfile) just before.
func RunScan(ch *Channel, s Settings, onSheet func(Sheet) error) (err error) {
	if _, err := ch.Checked(mustHex("d50000010808"), make([]byte, 8), 8); err != nil {
		return fmt.Errorf("open scan session: %w", err)
	}
	defer func() {
		if _, e := ch.Command(mustHex("d60000000000"), nil, 0); e != nil && err == nil {
			err = fmt.Errorf("release scan session: %w", e)
		}
	}()
	if _, err := ch.Checked(mustHex("d80000000000"), nil, 0); err != nil {
		return err
	}
	if _, err := ch.Checked(mustHex("e9000000000000200000"), WindowBlock(s), 0); err != nil {
		return err
	}
	if _, err := ch.Checked(mustHex("d40000005000"), ModeBlock(s), 0); err != nil {
		return err
	}
	if _, err := ch.RequestSense(); err != nil {
		return err
	}
	n := readLen(s)
	for pages := 0; ; pages++ {
		r, err := ch.Command(mustHex("e00000000000"), nil, 0)
		if err != nil {
			return err
		}
		if r.Status == CheckCondition {
			sense, err := ch.RequestSense()
			if err != nil {
				return err
			}
			if sense.NoPaper() {
				if pages == 0 {
					return ErrNoPaper
				}
				return nil
			}
			return &ScsiError{Op: 0xe0, Status: r.Status, Sense: &sense}
		}
		img, last, err := readPage(ch, n)
		if err != nil {
			return err
		}
		info, err := ch.Checked(infoCDB(last), nil, 0x20)
		if err != nil {
			return err
		}
		sh := Sheet{Front: img[0], Info: parseImageInfo(info.Data)}
		if s.Duplex {
			sh.Back = img[1]
		}
		if err := onSheet(sh); err != nil {
			return err
		}
	}
}
