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
	Quality   int // JPEG quality for re-encoding
}

// ProcessPage applies the options and returns the new JPEG and its size.
// Without any option the input is returned unchanged.
func ProcessPage(b []byte, o PageOptions) ([]byte, int, int, error) {
	src, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, 0, 0, err
	}
	r := src.Bounds()
	if !o.Crop && !o.Rotate180 && !o.Deskew && !o.Gray {
		return b, r.Dx(), r.Dy(), nil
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
	img := src
	if o.Crop {
		if box, ok := PaperBox(src); ok {
			if s, ok := src.(interface {
				SubImage(image.Rectangle) image.Image
			}); ok {
				img = s.SubImage(box)
			}
		}
	}
	if o.Rotate180 {
		img = rotate180(img)
	}
	var out bytes.Buffer
	q := o.Quality
	if q == 0 {
		q = 90
	}
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: q}); err != nil {
		return nil, 0, 0, err
	}
	nb := img.Bounds()
	return out.Bytes(), nb.Dx(), nb.Dy(), nil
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
	return box.Add(r.Min), true
}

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
