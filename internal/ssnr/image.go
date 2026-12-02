package ssnr

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"log/slog"
	"math"
)

// The iX1500 delivers each side as a JPEG of the whole scan area: the paper
// plus some background around it. ProcessPage optionally crops to the paper
// and turns the page by 180°. The paper detection follows the measurements
// and approach of ScanSnack (MIT): background ~235–240, paper ~252, a
// darker shadow at the paper edge.

const (
	cropScale       = 4    // analyse a 4× smaller image
	cropPercentile  = 0.75 // a row/column counts by its 75th percentile, so text does not matter
	cropMinContrast = 8    // paper must differ this much from the background (either way)
	cropMinFraction = 0.3  // smaller spans are treated as misdetection
)

// PageOptions controls ProcessPage.
type PageOptions struct {
	Crop   bool
	Deskew bool // straighten crooked paper (before cropping)
	// Gray turns the page into a one-channel gray JPEG. At 300 dpi the
	// iX1500 still sent colour with the gray mode block (seen live), so
	// AirScap converts it itself.
	Gray      bool
	Rotate180 bool
	// AutoRotate measures whether the text is upside down and turns the
	// page if so (see DetectUpsideDown). When the measurement is unclear,
	// Rotate180 decides as before.
	AutoRotate bool
	DPI        int // scan resolution, for AutoRotate (0: 300)
	Quality    int // JPEG quality for re-encoding
}

// ProcessPage applies the options and returns the new JPEG and its size.
// Without any option the input is returned unchanged.
func ProcessPage(b []byte, o PageOptions) ([]byte, int, int, error) {
	p := ProcessSheet([][]byte{b}, o)[0]
	return p.JPEG, p.Width, p.Height, p.Err
}

// ProcessedPage is one side returned by ProcessSheet.
type ProcessedPage struct {
	JPEG          []byte // nil for an empty side
	Width, Height int
	Err           error // the side could not be processed
}

// ProcessSheet processes the sides of one sheet (front, back). With
// AutoRotate, a side whose orientation is unclear (a cover page with little
// text, say) follows the other side of the same sheet: a sheet fed upside
// down has both sides upside down. If neither side is clear, Rotate180
// decides.
func ProcessSheet(sides [][]byte, o PageOptions) []ProcessedPage {
	out := make([]ProcessedPage, len(sides))
	imgs := make([]image.Image, len(sides))
	orient := make([]Orientation, len(sides))
	for i, b := range sides {
		if len(b) == 0 {
			continue
		}
		img, err := preparePage(b, o)
		if err != nil {
			out[i].Err = err
			continue
		}
		if img == nil { // nothing to do: keep the JPEG as it is
			cfg, err := jpeg.DecodeConfig(bytes.NewReader(b))
			out[i] = ProcessedPage{JPEG: b, Width: cfg.Width, Height: cfg.Height, Err: err}
			continue
		}
		imgs[i] = img
	}
	if o.Crop {
		cropSheet(imgs)
	}
	for i, img := range imgs {
		if img == nil {
			continue
		}
		if o.AutoRotate {
			orient[i] = DetectUpsideDown(img, o.DPI)
			slog.Debug("iX1500 orientation", "side", i, "ratio", math.Round(orient[i].Ratio*100)/100, "votes", orient[i].Votes,
				"lines", orient[i].Lines, "decided", orient[i].Decided, "upside_down", orient[i].Flip)
		}
	}
	for i, img := range imgs {
		if img == nil {
			continue
		}
		flip := o.Rotate180
		if o.AutoRotate {
			if d, ok := sheetOrientation(orient, i); ok {
				flip = d
			}
		}
		if flip {
			img = rotate180(img)
		}
		var buf bytes.Buffer
		q := o.Quality
		if q == 0 {
			q = 90
		}
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: q}); err != nil {
			out[i].Err = err
			continue
		}
		nb := img.Bounds()
		out[i] = ProcessedPage{JPEG: buf.Bytes(), Width: nb.Dx(), Height: nb.Dy()}
	}
	return out
}

// sheetOrientation decides side i: its own measurement if clear, otherwise
// that of another side of the sheet if exactly one decision is available.
func sheetOrientation(orient []Orientation, i int) (flip, ok bool) {
	if orient[i].Decided {
		return orient[i].Flip, true
	}
	for j, o := range orient {
		if j != i && o.Decided {
			return o.Flip, true
		}
	}
	return false, false
}

// preparePage decodes and applies everything but turning. It returns nil
// when no option asks for a change.
func preparePage(b []byte, o PageOptions) (image.Image, error) {
	if !o.Crop && !o.Rotate180 && !o.Deskew && !o.Gray && !o.AutoRotate {
		return nil, nil
	}
	src, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	if o.Gray {
		src = toGray(src)
	}
	if o.Deskew {
		angle, ok := SkewAngle(src)
		slog.Debug("iX1500 deskew", "measured", ok, "degrees", math.Round(angle*1800/math.Pi)/10)
		if ok && math.Abs(angle) >= deskewMin {
			src = rotate(src, angle, backgroundLevel(src))
		}
	}
	return src, nil
}

// cropSheet crops each side to its paper box, found by EdgeBox or else
// PaperBox. A side whose box cannot be found borrows the box of the other
// side of the sheet, mirrored left-right:
// both sides show the same sheet, seen from the other side. The borrowed
// box is used only if no print lies outside it.
func cropSheet(imgs []image.Image) {
	boxes := make([]image.Rectangle, len(imgs))
	found := make([]bool, len(imgs))
	for i, img := range imgs {
		if img == nil {
			continue
		}
		// The edges (shadow, bottom line, top band) mark the paper
		// whatever its brightness; the brightness map is the fallback,
		// for instance for dark paper, whose edge does not rise above the
		// shadow.
		method := "edges"
		boxes[i], found[i] = EdgeBox(img)
		if found[i] && !boxFits(img, boxes[i]) {
			found[i] = false
		}
		if !found[i] {
			method = "brightness"
			boxes[i], found[i] = PaperBox(img)
		}
		slog.Debug("iX1500 crop", "side", i, "found", found[i], "method", method, "box", boxes[i], "scan", img.Bounds())
	}
	// Both sides of a sheet have the same size. A box clearly smaller
	// than the other side's stopped at a fold or a printed line: take
	// the other side's box if it fits.
	for i, img := range imgs {
		for j, other := range imgs {
			if j == i || img == nil || other == nil || !found[i] || !found[j] {
				continue
			}
			a, b := boxes[i], boxes[j]
			if a.Dx()*100 >= b.Dx()*97 && a.Dy()*100 >= b.Dy()*97 {
				continue
			}
			if box, ok := mirroredBox(b, other.Bounds(), img.Bounds()); ok && boxFits(img, box) {
				slog.Debug("iX1500 crop: box smaller than the other side's", "side", i, "box", a, "other", box)
				boxes[i] = box
			}
		}
	}
	for i, img := range imgs {
		if img == nil || found[i] {
			continue
		}
		for j, other := range imgs {
			if j == i || other == nil || !found[j] {
				continue
			}
			box, ok := mirroredBox(boxes[j], other.Bounds(), img.Bounds())
			if ok && boxFits(img, box) {
				boxes[i], found[i] = box, true
				slog.Debug("iX1500 crop from the other side", "side", i, "box", box)
			} else {
				slog.Debug("iX1500 crop from the other side does not fit", "side", i, "box", box)
			}
			break
		}
	}
	for i, img := range imgs {
		if img == nil || !found[i] {
			continue
		}
		if s, ok := img.(interface {
			SubImage(image.Rectangle) image.Image
		}); ok {
			imgs[i] = s.SubImage(boxes[i])
		}
	}
}

// mirroredBox mirrors box, found on a scan with bounds from, left-right onto
// a scan with bounds to, and moves it inwards a little: the two sides are
// read by different sensors and may be a few pixels apart.
func mirroredBox(box, from, to image.Rectangle) (image.Rectangle, bool) {
	if absInt(from.Dx()-to.Dx()) > from.Dx()/50 || absInt(from.Dy()-to.Dy()) > from.Dy()/20 {
		return image.Rectangle{}, false
	}
	b := box.Sub(from.Min)
	const inset = 16
	m := image.Rect(from.Dx()-b.Max.X+inset, b.Min.Y+inset, from.Dx()-b.Min.X-inset, b.Max.Y-inset)
	m = m.Intersect(image.Rect(0, 0, to.Dx(), to.Dy()))
	if m.Dx() <= 0 || m.Dy() <= 0 {
		return image.Rectangle{}, false
	}
	return m.Add(to.Min), true
}

// boxFits reports whether box leaves no print outside it on src.
func boxFits(src image.Image, box image.Rectangle) bool {
	small, sw, sh := reduce(src)
	if small == nil {
		return false
	}
	pm, _ := newPaperMap(small, sw, sh) // only the background level is needed
	b := box.Sub(src.Bounds().Min)
	n, limit := inkOutside(pm, b.Min.X/cropScale, b.Min.Y/cropScale, b.Max.X/cropScale, b.Max.Y/cropScale)
	return n <= limit
}

// Rotate180JPEG turns a JPEG by 180°.
func Rotate180JPEG(b []byte, quality int) ([]byte, error) {
	out, _, _, err := ProcessPage(b, PageOptions{Rotate180: true, Quality: quality})
	return out, err
}

func rotate180(src image.Image) image.Image {
	r := src.Bounds()
	w, h := r.Dx(), r.Dy()
	if y, ok := src.(*image.YCbCr); ok {
		dst := image.NewYCbCr(image.Rect(0, 0, w, h), image.YCbCrSubsampleRatio444)
		for py := 0; py < h; py++ {
			for px := 0; px < w; px++ {
				sx, sy := r.Min.X+px, r.Min.Y+py
				yi, ci := y.YOffset(sx, sy), y.COffset(sx, sy)
				di := dst.YOffset(w-1-px, h-1-py)
				dst.Y[di], dst.Cb[di], dst.Cr[di] = y.Y[yi], y.Cb[ci], y.Cr[ci]
			}
		}
		return dst
	}
	if g, ok := src.(*image.Gray); ok {
		dst := image.NewGray(image.Rect(0, 0, w, h))
		for py := 0; py < h; py++ {
			for px := 0; px < w; px++ {
				dst.Pix[(h-1-py)*dst.Stride+(w-1-px)] = g.Pix[g.PixOffset(r.Min.X+px, r.Min.Y+py)]
			}
		}
		return dst
	}
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	for py := 0; py < h; py++ {
		for px := 0; px < w; px++ {
			dst.Set(w-1-px, h-1-py, src.At(r.Min.X+px, r.Min.Y+py))
		}
	}
	return dst
}

// luma returns the brightness at (x, y), fast for the usual JPEG types.
func luma(src image.Image) func(x, y int) uint8 {
	switch m := src.(type) {
	case *image.YCbCr:
		return func(x, y int) uint8 { return m.Y[m.YOffset(x, y)] }
	case *image.Gray:
		return func(x, y int) uint8 { return m.Pix[m.PixOffset(x, y)] }
	}
	return func(x, y int) uint8 { return color.GrayModel.Convert(src.At(x, y)).(color.Gray).Y }
}

// PaperBox finds the paper in a scan of the whole scan area. ok is false if
// it cannot be found reliably (low contrast, dark paper); then do not crop.
func PaperBox(src image.Image) (image.Rectangle, bool) {
	r := src.Bounds()
	small, sw, sh := reduce(src)
	if small == nil {
		return image.Rectangle{}, false
	}
	pm, ok := newPaperMap(small, sw, sh)
	if !ok {
		return image.Rectangle{}, false
	}
	x0, x1, okx := spanFrac(pm.colFrac())
	y0, y1, oky := spanFrac(pm.rowFrac())
	if !okx && !oky {
		return image.Rectangle{}, false
	}
	box := image.Rect(0, 0, r.Dx(), r.Dy())
	if okx { // one analysis step inwards so that no shadow remains
		box.Min.X, box.Max.X = (x0+1)*cropScale, min((x1-1)*cropScale, r.Dx())
	}
	if oky {
		box.Min.Y, box.Max.Y = (y0+1)*cropScale, min((y1-1)*cropScale, r.Dy())
	}
	if box.Dx() <= 0 || box.Dy() <= 0 {
		return image.Rectangle{}, false
	}
	// Safety net: the scanner background has no print. Clearly dark marks
	// outside the box mean the box cuts off part of the document (seen live
	// on off-white paper, about as bright as the background, where only a
	// quarter of the page was kept). Then better not crop at all.
	if n, limit := inkOutside(pm, box.Min.X/cropScale, box.Min.Y/cropScale, box.Max.X/cropScale, box.Max.Y/cropScale); n > limit {
		slog.Debug("iX1500 crop rejected: print outside the paper box", "box", box, "dark_blocks", n, "limit", limit,
			"background", pm.bg, "paper_above", pm.hi, "paper_below", pm.lo)
		return image.Rectangle{}, false
	}
	return box.Add(r.Min), true
}

// inkOutside counts reduced blocks that look like print (clearly darker
// than the background) outside the box [x0,x1)×[y0,y1), leaving a margin
// around the box for the shadow of the paper edge. limit allows for some
// dust.
func inkOutside(pm paperMap, x0, y0, x1, y1 int) (n, limit int) {
	mx, my := max(2, pm.sw/50), max(2, pm.sh/50)
	dark := pm.bg - cropInkDelta
	outside := 0
	for y := 0; y < pm.sh; y++ {
		for x := 0; x < pm.sw; x++ {
			if x >= x0-mx && x < x1+mx && y >= y0-my && y < y1+my {
				continue
			}
			outside++
			if int(pm.small[y*pm.sw+x]) < dark {
				n++
			}
		}
	}
	return n, max(20, outside/2000)
}

// cropInkDelta: a reduced block this much darker than the background counts
// as print.
const cropInkDelta = 70

func percentile(hist []int, n int) int {
	target := int(cropPercentile * float64(n))
	acc := 0
	for v, c := range hist {
		acc += c
		if acc >= target {
			return v
		}
	}
	return 255
}

// span returns the range of a brightness profile that belongs to the paper.
// toGray converts an image to 8-bit gray (the JPEG's own luma when it is
// YCbCr, so no colour conversion is needed).
func toGray(src image.Image) *image.Gray {
	if g, ok := src.(*image.Gray); ok {
		return g
	}
	r := src.Bounds()
	g := image.NewGray(image.Rect(0, 0, r.Dx(), r.Dy()))
	if y, ok := src.(*image.YCbCr); ok {
		for py := 0; py < r.Dy(); py++ {
			copy(g.Pix[py*g.Stride:py*g.Stride+r.Dx()], y.Y[y.YOffset(r.Min.X, r.Min.Y+py):])
		}
		return g
	}
	at := luma(src)
	for py := 0; py < r.Dy(); py++ {
		for px := 0; px < r.Dx(); px++ {
			g.Pix[py*g.Stride+px] = at(r.Min.X+px, r.Min.Y+py)
		}
	}
	return g
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
