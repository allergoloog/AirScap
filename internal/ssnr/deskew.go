package ssnr

import (
	"image"
	"image/draw"
	"log/slog"
	"math"
	"sort"
)

// Deskew. The iX1500 sends the whole scan area; paper that went in slightly
// crooked shows up as a tilted bright rectangle on a darker background, and
// a straight crop then leaves wedges of background along the edges. The
// angle is measured from the left and right paper edges: per row of a
// reduced image, the first and last position that is clearly paper; a
// straight line through those points (with outliers dropped) gives the
// tilt. Own code; no other project's implementation is used.

const (
	deskewMin       = 0.1 * math.Pi / 180 // smaller tilts are left alone
	deskewMax       = 6 * math.Pi / 180   // larger: probably a misdetection
	deskewAgree     = 0.8 * math.Pi / 180 // left and right edge must agree this well (a dark cover page: 0.6° apart)
	deskewMinPoints = 0.3                 // share of rows that must give a usable edge point
)

// SkewAngle returns the tilt of the paper in radians (positive: the paper
// leans to the right going down the image), and whether it was measured
// reliably.
func SkewAngle(src image.Image) (float64, bool) {
	small, sw, sh := reduce(src)
	if small == nil {
		return 0, false
	}
	pm, _ := newPaperMap(small, sw, sh)
	x0, x1, okx := spanFrac(pm.colFrac())
	y0, y1, oky := spanFrac(pm.rowFrac())
	if !okx || !oky {
		return 0, false
	}
	// Leave out the rows near the top and bottom edge: corners are often
	// dog-eared or torn. Search for the edges near the paper found, so that
	// a streak elsewhere in the background is not taken for an edge.
	m := (y1 - y0) / 10
	reach := sw / 20
	from, to := max(0, x0-reach), min(sw-1, x1-1+reach)
	var left, right [][2]float64
	for y := y0 + m; y < y1-m; y++ {
		paper := func(x int) bool { return pm.paper(x, y) && pm.paper(x+1, y) && pm.paper(x+2, y) }
		for x := from; x <= to-2; x++ {
			if paper(x) {
				if x > 0 { // not touching the image edge
					left = append(left, [2]float64{float64(y), float64(x)})
				}
				break
			}
		}
		for x := to - 2; x >= from; x-- {
			if paper(x) {
				if x+3 < sw {
					right = append(right, [2]float64{float64(y), float64(x + 2)})
				}
				break
			}
		}
	}
	need := int(deskewMinPoints * float64(y1-y0))
	al, okl := fitSlope(left, need)
	ar, okr := fitSlope(right, need)
	slog.Debug("iX1500 deskew edges", "left_points", len(left), "left_ok", okl, "left_deg", math.Atan(al)*180/math.Pi,
		"right_points", len(right), "right_ok", okr, "right_deg", math.Atan(ar)*180/math.Pi, "rows", y1-y0)
	var a float64
	switch {
	case okl && okr:
		if math.Abs(math.Atan(al)-math.Atan(ar)) > deskewAgree {
			return 0, false
		}
		a = (al + ar) / 2
	case okl:
		a = al
	case okr:
		a = ar
	default:
		return 0, false
	}
	angle := math.Atan(a)
	if math.Abs(angle) > deskewMax {
		return 0, false
	}
	return angle, true
}

// reduce returns block averages of the brightness, cropScale× smaller.
func reduce(src image.Image) ([]uint8, int, int) {
	r := src.Bounds()
	sw, sh := r.Dx()/cropScale, r.Dy()/cropScale
	if sw < 16 || sh < 16 {
		return nil, 0, 0
	}
	y := luma(src)
	small := make([]uint8, sw*sh)
	for by := 0; by < sh; by++ {
		for bx := 0; bx < sw; bx++ {
			sum := 0
			for dy := 0; dy < cropScale; dy++ {
				for dx := 0; dx < cropScale; dx++ {
					sum += int(y(r.Min.X+bx*cropScale+dx, r.Min.Y+by*cropScale+dy))
				}
			}
			small[by*sw+bx] = uint8(sum / (cropScale * cropScale))
		}
	}
	return small, sw, sh
}

// fitSlope fits x = a·y + b through the points by least squares, drops
// points far from the line and fits again. ok is false with too few points
// left.
func fitSlope(pts [][2]float64, need int) (float64, bool) {
	var a, med float64
	for round := 0; round < 8; round++ {
		if len(pts) < max(need, 8) {
			return 0, false
		}
		var sy, sx, syy, syx float64
		for _, p := range pts {
			sy += p[0]
			sx += p[1]
			syy += p[0] * p[0]
			syx += p[0] * p[1]
		}
		n := float64(len(pts))
		den := n*syy - sy*sy
		if den == 0 {
			return 0, false
		}
		a = (n*syx - sy*sx) / den
		b := (sx - a*sy) / n
		res := make([]float64, len(pts))
		for i, p := range pts {
			res[i] = math.Abs(p[1] - (a*p[0] + b))
		}
		sorted := append([]float64(nil), res...)
		sort.Float64s(sorted)
		med = sorted[len(sorted)/2]
		limit := math.Max(1.5, 3*med)
		kept := pts[:0:0]
		for i, p := range pts {
			if res[i] <= limit {
				kept = append(kept, p)
			}
		}
		if len(kept) == len(pts) {
			break
		}
		pts = kept
	}
	// Still dropping a few points after the last round is fine (an edge
	// is never perfectly straight), as long as enough points remain and
	// they lie close to the line.
	return a, len(pts) >= max(need, 8) && med <= 2
}

// rotate turns the image by angle (radians) around its centre, so that a
// paper tilted by angle becomes straight. Uncovered corners get fill.
func rotate(src image.Image, angle float64, fill uint8) image.Image {
	r := src.Bounds()
	w, h := r.Dx(), r.Dy()
	cx, cy := float64(w-1)/2, float64(h-1)/2
	cos, sin := math.Cos(angle), math.Sin(angle)

	var in []uint8
	var stride, ch int
	var out image.Image
	var dst []uint8
	if g, ok := src.(*image.Gray); ok {
		in, stride, ch = g.Pix[g.PixOffset(r.Min.X, r.Min.Y):], g.Stride, 1
		o := image.NewGray(image.Rect(0, 0, w, h))
		out, dst = o, o.Pix
	} else {
		rgba := image.NewRGBA(image.Rect(0, 0, w, h))
		draw.Draw(rgba, rgba.Bounds(), src, r.Min, draw.Src)
		in, stride, ch = rgba.Pix, rgba.Stride, 4
		o := image.NewRGBA(image.Rect(0, 0, w, h))
		out, dst = o, o.Pix
	}
	dstStride := w * ch
	for py := 0; py < h; py++ {
		dy := float64(py) - cy
		for px := 0; px < w; px++ {
			dx := float64(px) - cx
			// Source position: the inverse of rotating by angle.
			sx := cx + cos*dx + sin*dy
			sy := cy - sin*dx + cos*dy
			o := py*dstStride + px*ch
			x0, y0 := int(math.Floor(sx)), int(math.Floor(sy))
			if x0 < 0 || y0 < 0 || x0+1 >= w || y0+1 >= h {
				for c := 0; c < ch; c++ {
					dst[o+c] = fill
				}
				if ch == 4 {
					dst[o+3] = 255
				}
				continue
			}
			fx, fy := sx-float64(x0), sy-float64(y0)
			i00 := y0*stride + x0*ch
			i01, i10, i11 := i00+ch, i00+stride, i00+stride+ch
			for c := 0; c < ch; c++ {
				top := float64(in[i00+c])*(1-fx) + float64(in[i01+c])*fx
				bot := float64(in[i10+c])*(1-fx) + float64(in[i11+c])*fx
				dst[o+c] = uint8(top*(1-fy) + bot*fy + 0.5)
			}
		}
	}
	return out
}

// backgroundLevel is the brightness of the background around the paper, used
// to fill the corners a rotation uncovers (so that cropping still sees them
// as background).
func backgroundLevel(src image.Image) uint8 {
	small, sw, sh := reduce(src)
	if small == nil {
		return 255
	}
	pm, _ := newPaperMap(small, sw, sh)
	return uint8(pm.bg)
}
