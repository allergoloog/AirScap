package ssnr

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"math/rand"
	"testing"
)

// textPage draws a synthetic Latin-like text page at 150 dpi: lines of
// "letters" with an x-height body; some letters have an ascender, fewer a
// descender, as in Dutch or English text.
func textPage(seed int64, ink, paper color.Gray) *image.Gray {
	rng := rand.New(rand.NewSource(seed))
	const w, h = 1240, 1750 // A4 at 150 dpi
	img := image.NewGray(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = paper.Y
	}
	fill := func(x0, y0, x1, y1 int) {
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				img.SetGray(x, y, ink)
			}
		}
	}
	for base := 150; base < h-150; base += 26 {
		x := 120
		for x < w-160 {
			word := 2 + rng.Intn(8)
			for i := 0; i < word; i++ {
				fill(x, base-9, x+6, base) // x-height body
				switch r := rng.Float64(); {
				case r < 0.35:
					fill(x, base-15, x+2, base-9) // ascender
				case r < 0.47:
					fill(x+4, base, x+6, base+5) // descender
				}
				x += 8
			}
			x += 8
		}
	}
	return img
}

func turned(img image.Image) image.Image { return rotate180(img) }

func TestDetectUpsideDown(t *testing.T) {
	cases := []struct {
		name       string
		ink, paper uint8
	}{
		{"dark on light", 20, 250},
		{"light on dark", 245, 40},
	}
	for _, c := range cases {
		page := textPage(1, color.Gray{c.ink}, color.Gray{c.paper})
		if o := DetectUpsideDown(page, 150); !o.Decided || o.Flip {
			t.Errorf("%s upright: %+v", c.name, o)
		}
		if o := DetectUpsideDown(turned(page), 150); !o.Decided || !o.Flip {
			t.Errorf("%s upside down: %+v", c.name, o)
		}
	}

	// A scan at 300 dpi of the same page (each pixel doubled).
	small := textPage(2, color.Gray{20}, color.Gray{250})
	big := image.NewGray(image.Rect(0, 0, small.Rect.Dx()*2, small.Rect.Dy()*2))
	for y := 0; y < big.Rect.Dy(); y++ {
		for x := 0; x < big.Rect.Dx(); x++ {
			big.Pix[y*big.Stride+x] = small.Pix[(y/2)*small.Stride+x/2]
		}
	}
	if o := DetectUpsideDown(turned(big), 300); !o.Decided || !o.Flip {
		t.Errorf("300 dpi upside down: %+v", o)
	}

	blank := image.NewGray(image.Rect(0, 0, 1240, 1750))
	for i := range blank.Pix {
		blank.Pix[i] = 250
	}
	if o := DetectUpsideDown(blank, 150); o.Decided {
		t.Errorf("blank page decided: %+v", o)
	}
}

func TestSheetOrientation(t *testing.T) {
	up := Orientation{Decided: true, Flip: true}
	unclear := Orientation{}
	if f, ok := sheetOrientation([]Orientation{up, unclear}, 1); !ok || !f {
		t.Error("unclear back side should follow the front")
	}
	if f, ok := sheetOrientation([]Orientation{up, {Decided: true}}, 1); !ok || f {
		t.Error("a clear back side keeps its own decision")
	}
	if _, ok := sheetOrientation([]Orientation{unclear, unclear}, 0); ok {
		t.Error("nothing clear: undecided")
	}
}

func TestProcessSheetAutoRotate(t *testing.T) {
	enc := func(img image.Image) []byte {
		var b bytes.Buffer
		jpeg.Encode(&b, img, &jpeg.Options{Quality: 90})
		return b.Bytes()
	}
	front := enc(turned(textPage(3, color.Gray{20}, color.Gray{250})))
	// The back has too little text to decide on its own.
	back := image.NewGray(image.Rect(0, 0, 1240, 1750))
	for i := range back.Pix {
		back.Pix[i] = 250
	}
	for y := 300; y < 309; y++ {
		for x := 200; x < 400; x++ {
			back.SetGray(x, y, color.Gray{20})
		}
	}
	// Mark the back's top-left corner to see whether it was turned.
	for y := 0; y < 40; y++ {
		for x := 0; x < 40; x++ {
			back.SetGray(x, y, color.Gray{0})
		}
	}
	out := ProcessSheet([][]byte{front, enc(back), nil}, PageOptions{AutoRotate: true, DPI: 150})
	if out[0].Err != nil || out[1].Err != nil || out[2].JPEG != nil {
		t.Fatalf("unexpected result: %+v %+v %+v", out[0].Err, out[1].Err, out[2])
	}
	f, _ := jpeg.Decode(bytes.NewReader(out[0].JPEG))
	if o := DetectUpsideDown(f, 150); !o.Decided || o.Flip {
		t.Errorf("front not turned upright: %+v", o)
	}
	b, _ := jpeg.Decode(bytes.NewReader(out[1].JPEG))
	r := b.Bounds()
	if y, _, _, _ := b.At(r.Max.X-5, r.Max.Y-5).RGBA(); y>>8 > 60 {
		t.Error("back side did not follow the front")
	}
}

// A form: text plus many symmetric marks (boxes, dots) that add as much ink
// above as below their middle. Votes per line must still decide.
func TestDetectUpsideDownForm(t *testing.T) {
	page := textPage(4, color.Gray{20}, color.Gray{250})
	box := func(x0, y0, x1, y1 int) {
		for x := x0; x < x1; x++ {
			page.SetGray(x, y0, color.Gray{20})
			page.SetGray(x, y1-1, color.Gray{20})
		}
		for y := y0; y < y1; y++ {
			page.SetGray(x0, y, color.Gray{20})
			page.SetGray(x1-1, y, color.Gray{20})
		}
	}
	// Overwrite the right third with columns of input boxes and dots.
	for y := 140; y < 1600; y += 26 {
		for x := 840; x < 1200; x++ {
			for dy := -16; dy < 8; dy++ {
				page.SetGray(x, y+dy, color.Gray{250})
			}
		}
		box(850, y-14, 1000, y+6)
		for cx := 1040; cx < 1200; cx += 40 {
			for dy := -6; dy <= 6; dy++ {
				for dx := -6; dx <= 6; dx++ {
					if dx*dx+dy*dy <= 36 {
						page.SetGray(cx+dx, y-4+dy, color.Gray{20})
					}
				}
			}
		}
	}
	if o := DetectUpsideDown(turned(page), 150); !o.Decided || !o.Flip {
		t.Errorf("form upside down: %+v", o)
	}
	if o := DetectUpsideDown(page, 150); !o.Decided || o.Flip {
		t.Errorf("form upright: %+v", o)
	}
}
