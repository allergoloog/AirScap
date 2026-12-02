package ssnr

import (
	"bytes"
	"image"
	"image/jpeg"
)

// Blank reverse sides. The iX1500 has no blank-page removal of its own on
// this path, so a duplex scan of one-sided paper would deliver an empty page
// for every sheet. The measure is the fraction of pixels that are clearly
// darker than the paper, after ignoring a quarter inch at each edge, where
// shadow from the feeder lives. Mean brightness does not work: plain paper
// already scores as a few percent "dark" that way. Approach after the
// measurements described in panelbeater's docs/PROTOCOL.md; own code.

const (
	// inkDelta: a pixel counts as ink if it is this much darker than the paper.
	inkDelta = 64
	// BlankInkFraction: below this fraction of ink pixels a side is blank.
	// 0.0002 is 0.02%: on A4 at 300 dpi about 1,700 pixels, less than a
	// short line of small text.
	BlankInkFraction = 0.0002
)

// InkFraction returns the share of ink pixels in img, ignoring a margin of a
// quarter inch at dpi. It samples every second pixel in both directions.
func InkFraction(img image.Image, dpi int) float64 {
	m := dpi / 4
	if m < 4 {
		m = 4
	}
	r := img.Bounds().Inset(m)
	if r.Empty() {
		return 0
	}
	at := luma(img)
	var hist [256]int
	n := 0
	for y := r.Min.Y; y < r.Max.Y; y += 2 {
		for x := r.Min.X; x < r.Max.X; x += 2 {
			hist[at(x, y)]++
			n++
		}
	}
	paper := percentile(hist[:], n) // 75th percentile: paper on any page that is mostly paper
	limit := paper - inkDelta
	if limit <= 0 {
		return 1 // dark paper or a photo: never call it blank
	}
	ink := 0
	for v := 0; v < limit; v++ {
		ink += hist[v]
	}
	return float64(ink) / float64(n)
}

// IsBlankJPEG reports whether a side is blank, with the measured fraction.
// A JPEG that cannot be decoded is never blank.
func IsBlankJPEG(b []byte, dpi int) (bool, float64) {
	img, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		return false, -1
	}
	f := InkFraction(img, dpi)
	return f < BlankInkFraction, f
}
