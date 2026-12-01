package ssnr

import (
	"encoding/binary"
	"testing"
)

// scannerJPEG builds the header of a JPEG like the iX1500's at 600 dpi:
// SOF height 8808, width 5224, 4:4:4, one restart interval per block row,
// and entropy data with rst restart markers.
func scannerJPEG(rst int) []byte {
	b := []byte{0xff, 0xd8}
	b = append(b, 0xff, 0xc0, 0, 17, 8, 0x22, 0x68, 0x14, 0x68, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1)
	binary.BigEndian.PutUint16(b[2+5:], 8808)
	binary.BigEndian.PutUint16(b[2+7:], 5224)
	b = append(b, 0xff, 0xdd, 0, 4, 0x02, 0x8d) // 653 MCUs = one row of 8x8 blocks
	b = append(b, 0xff, 0xda, 0, 12, 3, 1, 0, 2, 0x11, 3, 0x11, 0, 0x3f, 0)
	for i := 0; i < rst; i++ {
		b = append(b, 0x12, 0xff, 0x00, 0x34, 0xff, byte(0xd0+i%8))
	}
	return append(b, 0x56, 0xff, 0xd9)
}

func sofHeight(b []byte) int { return int(binary.BigEndian.Uint16(b[2+5:])) }

func TestFixJPEGHeight(t *testing.T) {
	// 656 restart markers: 657 rows of 8 pixels.
	if got := sofHeight(FixJPEGHeight(scannerJPEG(656), 0)); got != 5256 {
		t.Errorf("height %d, want 5256", got)
	}
	// The restart markers win over the image info (which may be the other side's).
	if got := sofHeight(FixJPEGHeight(scannerJPEG(656), 5200)); got != 5256 {
		t.Errorf("height %d, want 5256", got)
	}
	// A complete image is left alone.
	full := scannerJPEG(1100)
	if got := FixJPEGHeight(full, 0); sofHeight(got) != 8808 || &got[0] != &full[0] {
		t.Error("complete image changed")
	}
	// Not a JPEG: unchanged.
	if got := FixJPEGHeight([]byte("not a jpeg"), 100); string(got) != "not a jpeg" {
		t.Error("garbage changed")
	}
}
