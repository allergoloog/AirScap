package ssnr

import (
	"bytes"
	"image"
	"image/jpeg"
)

// Rotate180JPEG decodes a JPEG, turns it by 180° and encodes it again.
// The iX1500 delivers pages upside down.
func Rotate180JPEG(b []byte, quality int) ([]byte, error) {
	src, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	r := src.Bounds()
	dst := image.NewRGBA(image.Rect(0, 0, r.Dx(), r.Dy()))
	w, h := r.Dx(), r.Dy()
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dst.Set(w-1-x, h-1-y, src.At(r.Min.X+x, r.Min.Y+y))
		}
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
