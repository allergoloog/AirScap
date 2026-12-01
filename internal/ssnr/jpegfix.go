package ssnr

import "encoding/binary"

// FixJPEGHeight corrects the height in a JPEG from the scanner. At 600 dpi
// the iX1500 writes the full height of the scan window (14.7 inch) into the
// frame header but stops the image data at the end of the paper, followed by
// the end marker; decoders then fail ("unexpected EOF") or show the missing
// part as gray (seen live). The real height follows from the restart markers
// (the scanner uses one restart interval per row of blocks); without them
// the image info of the sheet is used. The header is only ever made smaller.
func FixJPEGHeight(b []byte, infoHeight int) []byte {
	sof, sos := -1, -1
	dri := 0
	for i := 2; i+4 <= len(b); {
		if b[i] != 0xff {
			return b
		}
		m := b[i+1]
		if m == 0xd8 || (m >= 0xd0 && m <= 0xd7) || m == 0x01 || m == 0xff {
			i += 2
			continue
		}
		l := int(binary.BigEndian.Uint16(b[i+2:]))
		switch {
		case m == 0xc0 || m == 0xc1 || m == 0xc2:
			sof = i
		case m == 0xdd && l >= 4 && i+6 <= len(b):
			dri = int(binary.BigEndian.Uint16(b[i+4:]))
		case m == 0xda:
			sos = i + 2 + l
		}
		if sos >= 0 {
			break
		}
		i += 2 + l
	}
	if sof < 0 || sos < 0 || sof+10 > len(b) {
		return b
	}
	height := int(binary.BigEndian.Uint16(b[sof+5:]))
	width := int(binary.BigEndian.Uint16(b[sof+7:]))
	n := int(b[sof+9])
	if n < 1 || sof+10+3*n > len(b) || width == 0 {
		return b
	}
	hmax, vmax := 1, 1
	for c := 0; c < n; c++ {
		s := b[sof+10+3*c+1]
		hmax = max(hmax, int(s>>4))
		vmax = max(vmax, int(s&0x0f))
	}
	mcuW, mcuH := 8*hmax, 8*vmax
	perRow := (width + mcuW - 1) / mcuW

	real := 0
	if dri > 0 {
		rst := 0
		for i := sos; i+1 < len(b); i++ {
			if b[i] == 0xff && b[i+1] >= 0xd0 && b[i+1] <= 0xd7 {
				rst++
			}
		}
		mcus := (rst + 1) * dri
		real = (mcus + perRow - 1) / perRow * mcuH
	}
	if real == 0 {
		// No restart markers to count. The image info is read once per
		// sheet, so it may belong to the other side; only a fallback.
		real = infoHeight
	}
	if real <= 0 || real >= height {
		return b
	}
	out := append([]byte(nil), b...)
	binary.BigEndian.PutUint16(out[sof+5:], uint16(real))
	return out
}
