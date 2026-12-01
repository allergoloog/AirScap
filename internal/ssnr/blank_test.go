package ssnr

import (
	"bytes"
	"image"
	"image/jpeg"
	"math/rand"
	"testing"
)

// side builds an A4-sized gray page at 100 dpi: paper with sensor noise and
// faint show-through, a dark feeder shadow along the edges, and optionally
// some content.
func side(content func(img *image.Gray)) *image.Gray {
	const w, h = 827, 1169
	img := image.NewGray(image.Rect(0, 0, w, h))
	rng := rand.New(rand.NewSource(1))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			v := 248 + rng.Intn(7)
			if x < 6 || y < 6 || x >= w-6 || y >= h-6 {
				v = 60 // shadow inside the quarter-inch margin
			}
			if y > 300 && y < 310 && x > 200 && x < 600 {
				v = 215 // show-through from the front
			}
			img.Pix[y*img.Stride+x] = uint8(v)
		}
	}
	if content != nil {
		content(img)
	}
	return img
}

func encode(t *testing.T, img image.Image) []byte {
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestBlankSides(t *testing.T) {
	blank, f := IsBlankJPEG(encode(t, side(nil)), 100)
	if !blank {
		t.Errorf("empty side not blank, ink fraction %v", f)
	}

	text := side(func(img *image.Gray) { // three short lines of text
		for line := 0; line < 3; line++ {
			for y := 200 + line*30; y < 212+line*30; y++ {
				for x := 100; x < 500; x++ {
					if x%9 < 4 {
						img.Pix[y*img.Stride+x] = 20
					}
				}
			}
		}
	})
	if blank, f := IsBlankJPEG(encode(t, text), 100); blank {
		t.Errorf("text side called blank, ink fraction %v", f)
	}

	dark := image.NewGray(image.Rect(0, 0, 400, 400))
	for i := range dark.Pix {
		dark.Pix[i] = 40
	}
	if blank, _ := IsBlankJPEG(encode(t, dark), 100); blank {
		t.Error("dark page called blank")
	}
	if blank, _ := IsBlankJPEG([]byte("not a jpeg"), 300); blank {
		t.Error("undecodable data called blank")
	}
}

func TestProcessPageGray(t *testing.T) {
	src := image.NewYCbCr(image.Rect(0, 0, 64, 48), image.YCbCrSubsampleRatio420)
	for i := range src.Y {
		src.Y[i] = uint8(i)
	}
	for i := range src.Cb {
		src.Cb[i], src.Cr[i] = 60, 200 // strongly coloured
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, src, &jpeg.Options{Quality: 95}); err != nil {
		t.Fatal(err)
	}
	out, w, h, err := ProcessPage(b.Bytes(), PageOptions{Gray: true})
	if err != nil {
		t.Fatal(err)
	}
	img, err := jpeg.Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := img.(*image.Gray); !ok || w != 64 || h != 48 {
		t.Errorf("got %T %dx%d, want a 64x48 gray image", img, w, h)
	}
}
