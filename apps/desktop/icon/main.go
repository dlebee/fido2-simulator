// Command icon draws the app icon: a violet-to-blue rounded square with a
// white key, as a 1024 px PNG (Wails makes the .icns and .ico from it).
//
// Usage: go run ./icon build/appicon.png
package main

import (
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const size = 1024

// inside reports how much of the shape covers the point, from a signed
// distance d (negative inside), with one pixel of anti-aliasing.
func cover(d float64) float64 { return math.Max(0, math.Min(1, 0.5-d)) }

func roundRect(x, y, x0, y0, x1, y1, r float64) float64 {
	cx, cy := (x0+x1)/2, (y0+y1)/2
	hx, hy := (x1-x0)/2-r, (y1-y0)/2-r
	qx, qy := math.Abs(x-cx)-hx, math.Abs(y-cy)-hy
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
}

// key is the signed distance to a key lying on its side: a ring on the left,
// a shaft, and two teeth.
func key(x, y float64) float64 {
	s := float64(size)
	cx, cy := 0.36*s, 0.5*s
	ring := math.Abs(math.Hypot(x-cx, y-cy)-0.105*s) - 0.05*s
	shaft := roundRect(x, y, 0.43*s, 0.465*s, 0.80*s, 0.535*s, 0.02*s)
	t1 := roundRect(x, y, 0.66*s, 0.50*s, 0.71*s, 0.62*s, 0.015*s)
	t2 := roundRect(x, y, 0.74*s, 0.50*s, 0.79*s, 0.59*s, 0.015*s)
	return math.Min(ring, math.Min(shaft, math.Min(t1, t2)))
}

func main() {
	out := "build/appicon.png"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	s := float64(size)
	from := [3]float64{0.42, 0.30, 0.95}
	to := [3]float64{0.24, 0.78, 1.0}
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			x, y := float64(px)+0.5, float64(py)+0.5
			a := cover(roundRect(x, y, 0.06*s, 0.06*s, 0.94*s, 0.94*s, 0.22*s))
			if a == 0 {
				continue
			}
			t := math.Max(0, math.Min(1, (x+y)/(2*s)))
			k := cover(key(x, y))
			var c [3]float64
			for i := range c {
				c[i] = (from[i]+(to[i]-from[i])*t)*(1-k) + k
			}
			img.SetNRGBA(px, py, color.NRGBA{uint8(c[0]*255 + 0.5), uint8(c[1]*255 + 0.5), uint8(c[2]*255 + 0.5), uint8(a*255 + 0.5)})
		}
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		panic(err)
	}
	f, err := os.Create(out)
	if err != nil {
		panic(err)
	}
	if err := png.Encode(f, img); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
