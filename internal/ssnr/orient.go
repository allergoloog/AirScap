package ssnr

import (
	"image"
	"sort"
)

// Upside-down detection for text pages.
//
// In Latin script more letters reach above the x-height (b, d, f, h, k, l,
// t, capitals, digits) than below the baseline (g, j, p, q, y). Per text
// line, the ink above the dense middle band ("core") therefore outweighs the
// ink below it. On a page turned by 180° it is the other way round. The
// measurement works on a 150 dpi gray copy, in vertical strips so that
// columns and pictures beside the text do not merge lines. Dark text on a
// light background and light text on a dark background (cover pages) both
// count.
//
// Only 180° is detected; pages lying sideways (90°/270°) are left alone.

const (
	orientDPI      = 150  // analysis resolution
	orientStrip    = 200  // strip width at orientDPI (~1.3 inch)
	orientCell     = 64   // background cells at orientDPI
	orientMinLineH = 10   // text line height at orientDPI: ~5 to ~29 pt
	orientMaxLineH = 60   //
	orientCore     = 0.45 // core rows have at least this share of the line's peak ink
	orientLineLean = 0.2  // a line votes when (above-below)/(above+below) exceeds this
	orientMinVotes = 6    // net votes needed to decide
	orientMinShare = 0.25 // and net votes as a share of all measured lines
)

// Orientation is the result of DetectUpsideDown.
type Orientation struct {
	Ratio   float64 // ink above the core / ink below it, all lines (>1: upright); for the log
	Votes   int     // lines leaning upright minus lines leaning upside down
	Lines   int     // text lines measured
	Decided bool    // the evidence is clear enough to act on
	Flip    bool    // the page is upside down (only meaningful when Decided)
}

// DetectUpsideDown measures whether a page scanned at dpi is upside down.
func DetectUpsideDown(src image.Image, dpi int) Orientation {
	g, w, h := orientGray(src, dpi)
	if g == nil {
		return Orientation{}
	}
	ink := orientInk(g, w, h)
	var o Orientation
	var up, down float64
	for x0 := 0; x0+orientStrip/2 <= w; x0 += orientStrip / 2 {
		x1 := min(x0+orientStrip, w)
		u, d, v, n := stripLines(ink, w, h, x0, x1)
		up += u
		down += d
		o.Votes += v
		o.Lines += n
	}
	if down > 0 {
		o.Ratio = up / down
	}
	// Each line votes, rather than adding up all ink: symmetric marks
	// (boxes, bullets, form fields) would otherwise pull the total towards
	// 1, as on a filled-in form where the summed ratio was 0.82 but 46 more
	// lines leaned upside down than upright.
	v := o.Votes
	if v < 0 {
		v = -v
	}
	if v >= orientMinVotes && float64(v) >= orientMinShare*float64(o.Lines) {
		o.Decided, o.Flip = true, o.Votes < 0
	}
	return o
}

// orientGray reduces src to about orientDPI by averaging.
func orientGray(src image.Image, dpi int) ([]uint8, int, int) {
	if dpi <= 0 {
		dpi = 300
	}
	f := max(1, (dpi+orientDPI/2)/orientDPI)
	r := src.Bounds()
	w, h := r.Dx()/f, r.Dy()/f
	if w < orientStrip/2 || h < orientMaxLineH {
		return nil, 0, 0
	}
	y := luma(src)
	g := make([]uint8, w*h)
	for by := 0; by < h; by++ {
		for bx := 0; bx < w; bx++ {
			sum := 0
			for dy := 0; dy < f; dy++ {
				for dx := 0; dx < f; dx++ {
					sum += int(y(r.Min.X+bx*f+dx, r.Min.Y+by*f+dy))
				}
			}
			g[by*w+bx] = uint8(sum / (f * f))
		}
	}
	return g, w, h
}

// orientInk marks text pixels: clearly darker than a light local background,
// or clearly lighter than a dark one. The local background is the median of
// cell of orientCell pixels.
func orientInk(g []uint8, w, h int) []bool {
	cw, ch := (w+orientCell-1)/orientCell, (h+orientCell-1)/orientCell
	med := make([]int, cw*ch)
	buf := make([]int, 0, orientCell*orientCell)
	for cy := 0; cy < ch; cy++ {
		for cx := 0; cx < cw; cx++ {
			buf = buf[:0]
			for y := cy * orientCell; y < min((cy+1)*orientCell, h); y++ {
				for x := cx * orientCell; x < min((cx+1)*orientCell, w); x++ {
					buf = append(buf, int(g[y*w+x]))
				}
			}
			sort.Ints(buf)
			med[cy*cw+cx] = buf[len(buf)/2]
		}
	}
	ink := make([]bool, w*h)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			bg := med[(y/orientCell)*cw+x/orientCell]
			v := int(g[y*w+x])
			if bg >= 110 {
				ink[y*w+x] = v < bg*6/10
			} else {
				ink[y*w+x] = v > bg+(255-bg)*4/10
			}
		}
	}
	return ink
}

// stripLines finds text lines in columns [x0, x1), adds up the ink above
// and below each line's core, and counts each line as a vote: +1 when it
// clearly leans upright, -1 when it clearly leans upside down.
func stripLines(ink []bool, w, h, x0, x1 int) (up, down float64, votes, n int) {
	rows := make([]float64, h)
	for y := 0; y < h; y++ {
		c := 0
		for x := x0; x < x1; x++ {
			if ink[y*w+x] {
				c++
			}
		}
		rows[y] = float64(c)
	}
	for y := 0; y < h; {
		if rows[y] <= 2 {
			y++
			continue
		}
		end := y
		for end < h && rows[end] > 2 {
			end++
		}
		if lh := end - y; lh >= orientMinLineH && lh <= orientMaxLineH {
			p := rows[y:end]
			peak := 0.0
			for _, v := range p {
				peak = max(peak, v)
			}
			c0, c1 := -1, -1
			for i, v := range p {
				if v > orientCore*peak {
					if c0 < 0 {
						c0 = i
					}
					c1 = i
				}
			}
			// Text lines have a core band with room above or below it;
			// a solid blob (photo, logo, rule) is mostly core.
			if core := c1 - c0 + 1; core >= 3 && core*10 <= lh*8 {
				var u, d float64
				for _, v := range p[:c0] {
					u += v
				}
				for _, v := range p[c1+1:] {
					d += v
				}
				if u+d >= 5 {
					up += u
					down += d
					n++
					switch lean := (u - d) / (u + d); {
					case lean > orientLineLean:
						votes++
					case lean < -orientLineLean:
						votes--
					}
				}
			}
		}
		y = end
	}
	return up, down, votes, n
}
