package ssnr

import "sort"

// paperMap tells, per block of the reduced image, whether it is paper or
// background. The background is measured along the left, right and top edge
// (the scanner stops at the end of the paper, so the bottom may be paper).
// A block is paper when it differs clearly from the background, brighter or
// darker: a white sheet on the grey background and a dark cover page (seen
// live at 600 dpi, where a brightness-only test left the cover uncropped
// and cut a dark band off the back) are both found.
type paperMap struct {
	small  []uint8
	sw, sh int
	bg     int
	hi, lo int // paper is brighter than hi or darker than lo
}

func newPaperMap(small []uint8, sw, sh int) (paperMap, bool) {
	e := max(1, sw/100)
	var border []int
	for y := 0; y < sh; y++ {
		for x := 0; x < e; x++ {
			border = append(border, int(small[y*sw+x]), int(small[y*sw+sw-1-x]))
		}
	}
	for y := 0; y < max(1, sh/100); y++ {
		for x := 0; x < sw; x++ {
			border = append(border, int(small[y*sw+x]))
		}
	}
	sort.Ints(border)
	bg := border[len(border)/2]

	// Thresholds halfway between the background and the paper, so that
	// the darker shading of the background next to the sheet (about 10
	// levels at 600 dpi) and the shadow of the edge stay background.
	var hist [256]int
	for _, v := range small {
		hist[v]++
	}
	at := func(q float64) int {
		k := int(q * float64(len(small)))
		for v, c := range hist {
			if k -= c; k < 0 {
				return v
			}
		}
		return 255
	}
	m := paperMap{small: small, sw: sw, sh: sh, bg: bg, hi: 256, lo: -1}
	if pb := at(0.90); pb-bg >= cropMinContrast {
		m.hi = (bg + pb) / 2
	}
	if pd := at(0.05); bg-pd >= cropDarkContrast {
		m.lo = (bg + pd) / 2
	}
	return m, m.hi <= 255 || m.lo >= 0
}

// cropDarkContrast: dark paper (a cover) must be this much darker than the
// background before darkness counts as paper.
const cropDarkContrast = 40

func (m paperMap) paper(x, y int) bool {
	v := int(m.small[y*m.sw+x])
	return v > m.hi || v < m.lo
}

func (m paperMap) colFrac() []float64 {
	f := make([]float64, m.sw)
	for x := 0; x < m.sw; x++ {
		n := 0
		for y := 0; y < m.sh; y++ {
			if m.paper(x, y) {
				n++
			}
		}
		f[x] = float64(n) / float64(m.sh)
	}
	return f
}

func (m paperMap) rowFrac() []float64 {
	f := make([]float64, m.sh)
	for y := 0; y < m.sh; y++ {
		n := 0
		for x := 0; x < m.sw; x++ {
			if m.paper(x, y) {
				n++
			}
		}
		f[y] = float64(n) / float64(m.sw)
	}
	return f
}

// spanFrac finds the paper in a profile of paper fractions. Positions above
// half the typical paper fraction form runs (short gaps allowed). The
// longest run is the core; neighbouring runs of at least cropMinRun of the
// profile, separated from it by less than cropMaxGap, are joined to it.
//
// Joining matters for paper that is hardly brighter than the background:
// show-through of dark bars on the other side split a sheet into several
// runs (seen live), and the longest run alone kept only part of the page.
// A dust streak in the background is narrower than cropMinRun and is
// ignored.
func spanFrac(f []float64) (int, int, bool) {
	n := len(f)
	sorted := append([]float64(nil), f...)
	sort.Float64s(sorted)
	top := sorted[n*95/100]
	if top < 0.2 {
		return 0, 0, false
	}
	thr := top / 2
	gap := max(2, n/50)
	type run struct{ lo, hi int }
	var runs []run
	lo, hi, miss := -1, -1, 0
	for i, v := range f {
		if v > thr {
			if lo < 0 {
				lo = i
			}
			hi, miss = i+1, 0
		} else if lo >= 0 {
			miss++
			if miss > gap {
				runs = append(runs, run{lo, hi})
				lo, miss = -1, 0
			}
		}
	}
	if lo >= 0 {
		runs = append(runs, run{lo, hi})
	}
	if len(runs) == 0 {
		return 0, 0, false
	}
	core := 0
	for i, r := range runs {
		if r.hi-r.lo > runs[core].hi-runs[core].lo {
			core = i
		}
	}
	first, last := runs[core].lo, runs[core].hi
	minRun := max(1, int(cropMinRun*float64(n)))
	maxGap := int(cropMaxGap * float64(n))
	for i := core - 1; i >= 0; i-- { // join runs before the core
		r := runs[i]
		if first-r.hi > maxGap {
			break
		}
		if r.hi-r.lo >= minRun {
			first = r.lo
		}
	}
	for i := core + 1; i < len(runs); i++ { // and after it
		r := runs[i]
		if r.lo-last > maxGap {
			break
		}
		if r.hi-r.lo >= minRun {
			last = r.hi
		}
	}
	if float64(last-first) < cropMinFraction*float64(n) {
		return 0, 0, false
	}
	return first, last, true
}

const (
	// cropMinRun: a run of paper positions shorter than this share of the
	// profile is not joined (dust, a streak in the background).
	cropMinRun = 0.02
	// cropMaxGap: runs further apart than this share are separate things.
	cropMaxGap = 0.1
)
