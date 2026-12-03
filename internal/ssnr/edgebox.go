package ssnr

import (
	"image"
	"sort"
)

// EdgeBox finds the paper by its edges rather than by its brightness, for
// paper that is hardly brighter than the scanner background (off-white,
// recycled; seen live at 240–244 against 235–238). The iX1500 shows each
// edge clearly (measured on raw pages):
//
//   - left and right: usually a shadow next to the paper (some 25 levels
//     darker than the background, sometimes hardly 10), then a sharp rise
//     to the paper; the edge is that rise, the first column clearly
//     brighter than the background after it;
//   - bottom: a very dark line right below the paper (85–120);
//   - top: a bright band where the paper begins (up to 255).
//
// Profiles are medians over the middle 80 % of rows or columns, so print on
// the page hardly matters; each edge is searched from the outside in, so
// the first rise met is the paper's; something far darker than a shadow
// first (a printed frame) means failure. ok is false when the left or right
// edge is not found.
func EdgeBox(src image.Image) (image.Rectangle, bool) {
	r := src.Bounds()
	small, sw, sh := reduce(src)
	if small == nil {
		return image.Rectangle{}, false
	}
	pm, _ := newPaperMap(small, sw, sh) // background level only
	bg := pm.bg

	col := make([]int, sw)
	buf := make([]int, 0, sh)
	for x := 0; x < sw; x++ {
		buf = buf[:0]
		for y := sh / 10; y < sh*9/10; y++ {
			buf = append(buf, int(small[y*sw+x]))
		}
		col[x] = median(buf)
	}
	row := make([]int, sh)
	buf = make([]int, 0, sw)
	for y := 0; y < sh; y++ {
		buf = buf[:0]
		for x := sw / 10; x < sw*9/10; x++ {
			buf = append(buf, int(small[y*sw+x]))
		}
		row[y] = median(buf)
	}
	paper := max(bg, median(append([]int(nil), col[sw/4:sw*3/4]...)))

	// riseEdge walks from start in steps of dir for at most limit
	// positions, through the background and the shadow, to the first
	// position clearly brighter than the background: the paper. Meeting
	// something far darker than any shadow first (print, such as a
	// striped border) means this is not the paper's edge: fail. Dark
	// paper never rises above the background: fail, and the brightness
	// map takes over.
	bright := pct(append([]int(nil), col...), 90)
	rise := bg + max(edgeMinRise, (bright-bg)/2)
	riseEdge := func(p []int, start, dir, limit int) (int, bool) {
		seen := false // the scan area's outer columns can be brighter
		for i, n := start, 0; n < limit; i, n = i+dir, n+1 {
			if p[i] < bg-edgeMaxShadow {
				return 0, false
			}
			if p[i] < rise {
				seen = true
			} else if seen {
				return i, true
			}
		}
		return 0, false
	}

	// shadowEdge walks from start in steps of dir (+1 or -1) for at most
	// limit positions: the first position clearly darker than the
	// background (by depth) starts the shadow.
	shadowEdge := func(p []int, start, dir, limit, depth int) (int, bool) {
		i, end := start, start+dir*limit
		for ; i != end; i += dir {
			if p[i] < bg-depth {
				break
			}
		}
		if i == end {
			return 0, false
		}
		// Follow the shadow down to its darkest point; the edge is where
		// the profile first comes halfway back up to the paper. Stopping
		// at the first rise keeps dark print further in (a black bar on a
		// form, seen live) from being taken for the shadow.
		lo := p[i]
		for j := i; j != end; j += dir {
			if p[j] < lo {
				lo = p[j]
			} else if p[j] >= lo+(paper-lo)/2 {
				return j, true
			}
		}
		return 0, false
	}

	left, okl := riseEdge(col, 0, 1, sw/8)
	right, okr := riseEdge(col, sw-1, -1, sw/8)
	if !okl || !okr || right-left < sw/3 {
		return image.Rectangle{}, false
	}
	bottom, okb := shadowEdge(row, sh-1, -1, sh/8, edgeLineDepth)
	if !okb {
		bottom = sh - 1
	}
	top := 0
	for y := 0; y < sh/8; y++ {
		if row[y] > bg+edgeTopRise {
			top = y
			break
		}
	}
	if bottom-top < sh/4 {
		return image.Rectangle{}, false
	}
	// One analysis step inwards, as PaperBox does.
	box := image.Rect((left+1)*cropScale, (top+1)*cropScale, (right-1)*cropScale, (bottom-1)*cropScale)
	box = box.Intersect(image.Rect(0, 0, r.Dx(), r.Dy()))
	if box.Dx() <= 0 || box.Dy() <= 0 {
		return image.Rectangle{}, false
	}
	return box.Add(r.Min), true
}

const (
	edgeMinRise   = 4  // paper: at least this much brighter than the background
	edgeMaxShadow = 60 // a side shadow is never this much darker
	edgeLineDepth = 40 // bottom line: this much darker
	edgeTopRise   = 4  // top band: this much brighter
)

func median(v []int) int {
	if len(v) == 0 {
		return 0
	}
	sort.Ints(v)
	return v[len(v)/2]
}

// pct returns the p-th percentile of v (sorted in place).
func pct(v []int, p int) int {
	if len(v) == 0 {
		return 0
	}
	sort.Ints(v)
	return v[min(len(v)-1, len(v)*p/100)]
}
