package ssnr

import (
	"bytes"
	"image"
	"image/jpeg"
	"math"
	"testing"
)

// tilted draws a scan: dark background, a paper rectangle tilted by deg
// degrees (positive: leaning left going down, so SkewAngle reports -deg),
// some text lines on it.
func tilted(deg float64) *image.Gray {
	const w, h, pw, ph = 1000, 1300, 800, 1100
	img := image.NewGray(image.Rect(0, 0, w, h))
	a := deg * math.Pi / 180
	cos, sin := math.Cos(a), math.Sin(a)
	cx, cy := float64(w)/2, float64(h)/2
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			// Paper coordinates: undo the tilt.
			dx, dy := float64(x)-cx, float64(y)-cy
			u := cos*dx + sin*dy
			v := -sin*dx + cos*dy
			c := uint8(232)
			if math.Abs(u) < pw/2 && math.Abs(v) < ph/2 {
				c = 252
				if int(v+ph/2)%40 < 6 && math.Abs(u) < pw/2-80 && int(u)%9 < 5 {
					c = 30
				}
			}
			img.Pix[y*img.Stride+x] = c
		}
	}
	return img
}

func TestSkewAngle(t *testing.T) {
	for _, deg := range []float64{-2.5, -0.8, 0.6, 1.5, 3} {
		got, ok := SkewAngle(tilted(deg))
		if !ok {
			t.Errorf("%v°: not measured", deg)
			continue
		}
		if math.Abs(got*180/math.Pi+deg) > 0.2 {
			t.Errorf("%v°: measured %.2f°", deg, got*180/math.Pi)
		}
	}
	if got, ok := SkewAngle(tilted(0)); ok && math.Abs(got) >= deskewMin {
		t.Errorf("straight page measured as %.2f°", got*180/math.Pi)
	}
}

func TestDeskewStraightens(t *testing.T) {
	src := tilted(2)
	angle, ok := SkewAngle(src)
	if !ok {
		t.Fatal("not measured")
	}
	out := rotate(src, angle, backgroundLevel(src))
	after, ok := SkewAngle(out)
	if ok && math.Abs(after) > 0.15*math.Pi/180 {
		t.Errorf("still tilted after rotating: %.2f°", after*180/math.Pi)
	}
}

func TestProcessPageDeskewCrop(t *testing.T) {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, tilted(2), &jpeg.Options{Quality: 92}); err != nil {
		t.Fatal(err)
	}
	out, w, h, err := ProcessPage(b.Bytes(), PageOptions{Deskew: true, Crop: true})
	if err != nil {
		t.Fatal(err)
	}
	if w < 760 || w > 820 || h < 1060 || h > 1120 {
		t.Errorf("cropped to %dx%d, want about 800x1100", w, h)
	}
	img, err := jpeg.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	// No background wedges left at the corners.
	y := luma(img)
	r := img.Bounds()
	for _, p := range []image.Point{{r.Min.X + 2, r.Min.Y + 2}, {r.Max.X - 3, r.Min.Y + 2}, {r.Min.X + 2, r.Max.Y - 3}, {r.Max.X - 3, r.Max.Y - 3}} {
		if v := y(p.X, p.Y); v < 245 {
			t.Errorf("corner %v is background (%d)", p, v)
		}
	}
}
