package ssnr

import (
	"bytes"
	"image"
	"image/color"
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

// A blank A4 side at 150 dpi with, optionally, a crease (a slanted grey line
// in pieces), a dark rule, or a word of text.
func creasePage(crease, rule, word bool) *image.Gray {
	const w, h = 1240, 1754
	img := image.NewGray(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = 252
	}
	if crease {
		for x := 40; x < w-40; x++ {
			if (x/90)%3 == 2 { // gaps between the pieces
				continue
			}
			y := 870 + x/200 // slanted
			img.SetGray(x, y, color.Gray{170})
			if x%3 == 0 {
				img.SetGray(x, y+1, color.Gray{180})
			}
		}
	}
	if rule {
		for x := 200; x < 1000; x++ {
			img.SetGray(x, 1200, color.Gray{20})
			img.SetGray(x, 1201, color.Gray{20})
		}
	}
	if word {
		for i := 0; i < 6; i++ { // six "letters"
			for y := 400; y < 418; y++ {
				for x := 300 + i*14; x < 310+i*14; x++ {
					img.SetGray(x, y, color.Gray{30})
				}
			}
		}
	}
	return img
}

func TestBlankIgnoresCrease(t *testing.T) {
	cases := []struct {
		name               string
		crease, rule, word bool
		blank              bool
	}{
		{"crease only", true, false, false, true},
		{"crease and a word", true, false, true, false},
		{"dark printed rule", false, true, false, false},
	}
	for _, c := range cases {
		f := InkFraction(creasePage(c.crease, c.rule, c.word), 150)
		if got := f < BlankInkFraction; got != c.blank {
			t.Errorf("%s: blank=%v (ink %.2g), want %v", c.name, got, f, c.blank)
		}
	}
}
