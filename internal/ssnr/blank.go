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
	f := float64(ink) / float64(n)
	// Close to the threshold, check whether the ink is only fold lines.
	if f >= BlankInkFraction && f < 10*BlankInkFraction {
		f -= float64(foldLineInk(img, r, limit, dpi)) / float64(n)
	}
	return f
}

// foldLineInk counts the sampled ink pixels in r that belong to fold or
// crease lines: on a folded letter's blank back, a crease showed as a
// slanted grey line of 1–3 pixels in pieces across the page (seen live:
// pixels 153–189 on paper 253, printed ink is mostly far darker), enough to
// make the side count as printed. Ink points within a few pixels of each
// other form a group; a group is a crease piece when it is long (at least
// a fifth of an inch), straight and thin (8 times longer than wide, at
// most 3 sampled pixels thick on average) and grey on average (lighter than
// paper − 128). Text and handwriting are neither that thin and straight
// nor, mostly, that light.
func foldLineInk(img image.Image, r image.Rectangle, limit, dpi int) int {
	at := luma(img)
	paper := limit + inkDelta
	type pt struct{ x, y int }
	var pts []pt
	var val []int
	idx := map[pt]int{}
	for y := r.Min.Y; y < r.Max.Y; y += 2 {
		for x := r.Min.X; x < r.Max.X; x += 2 {
			if v := int(at(x, y)); v < limit {
				p := pt{(x - r.Min.X) / 2, (y - r.Min.Y) / 2}
				idx[p] = len(pts)
				pts = append(pts, p)
				val = append(val, v)
			}
		}
	}
	const reach = 3 // sampled pixels
	minLong := max(4, dpi/10)
	seen := make([]bool, len(pts))
	line := 0
	for i := range pts {
		if seen[i] {
			continue
		}
		seen[i] = true
		group := []int{i}
		sum := 0
		minX, maxX, minY, maxY := pts[i].x, pts[i].x, pts[i].y, pts[i].y
		for k := 0; k < len(group); k++ {
			p := pts[group[k]]
			sum += val[group[k]]
			for dy := -reach; dy <= reach; dy++ {
				for dx := -reach; dx <= reach; dx++ {
					if j, ok := idx[pt{p.x + dx, p.y + dy}]; ok && !seen[j] {
						seen[j] = true
						group = append(group, j)
						q := pts[j]
						minX, maxX = min(minX, q.x), max(maxX, q.x)
						minY, maxY = min(minY, q.y), max(maxY, q.y)
					}
				}
			}
		}
		lx, ly := maxX-minX+1, maxY-minY+1
		long, short := max(lx, ly), min(lx, ly)
		grey := sum/len(group) > paper-128
		if long >= minLong && long >= 8*short && len(group) <= 3*long && grey {
			line += len(group)
		}
	}
	return line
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
