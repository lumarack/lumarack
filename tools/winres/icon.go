//nolint:gosec // G115: image sizes are at most 256 and offsets a few hundred KiB.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/png"
	"math"
)

// iconSizes are the images of the source icon: title bar and taskbar at
// 100 to 200 % scaling, Alt+Tab, Explorer's large views.
var iconSizes = []int{16, 20, 24, 32, 40, 48, 64, 256}

// The shapes of assets/logo/favicon.svg, in its coordinates (viewBox
// -12 -20 160 160).
const (
	viewX, viewY, viewSize = -12.0, -20.0, 160.0
	supersample            = 8
)

var (
	tile  = color.NRGBA{0x0e, 0x11, 0x16, 0xff}
	frame = color.NRGBA{0xe6, 0xe8, 0xec, 0xff}
	unit  = color.NRGBA{0x3a, 0x41, 0x50, 0xff}
	amber = color.NRGBA{0xf5, 0xa5, 0x24, 0xff}
)

// shape is a filled area: it reports whether a point lies inside.
type shape struct {
	color  color.NRGBA
	inside func(x, y float64) bool
}

// roundRect is the distance from a point to a rounded rectangle's edge,
// negative inside.
func roundRect(px, py, x, y, w, h, r float64) float64 {
	qx := math.Abs(px-(x+w/2)) - (w/2 - r)
	qy := math.Abs(py-(y+h/2)) - (h/2 - r)
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
}

func filled(c color.NRGBA, x, y, w, h, r float64) shape {
	return shape{c, func(px, py float64) bool { return roundRect(px, py, x, y, w, h, r) <= 0 }}
}

// stroked is an SVG stroke along a rounded rectangle.
func stroked(c color.NRGBA, x, y, w, h, r, width float64) shape {
	return shape{c, func(px, py float64) bool { return math.Abs(roundRect(px, py, x, y, w, h, r)) <= width/2 }}
}

// line is an SVG line with round caps.
func line(c color.NRGBA, x1, y1, x2, y2, width float64) shape {
	return shape{c, func(px, py float64) bool {
		dx, dy := x2-x1, y2-y1
		t := math.Max(0, math.Min(1, ((px-x1)*dx+(py-y1)*dy)/(dx*dx+dy*dy)))
		return math.Hypot(px-x1-t*dx, py-y1-t*dy) <= width/2
	}}
}

var favicon = []shape{
	filled(tile, -12, -20, 160, 160, 36),
	stroked(frame, 12, 12, 84, 96, 18, 12),
	filled(unit, 28, 28, 52, 16, 4),
	filled(amber, 28, 52, 52, 16, 4),
	filled(unit, 28, 76, 52, 16, 4),
	line(amber, 112, 60, 128, 60, 11),
	line(amber, 110, 42, 122, 32, 11),
	line(amber, 110, 78, 122, 88, 11),
}

// pixel16 is the mark redrawn on a 16px grid, so the rack, the lit unit and
// the light stay sharp in a title bar. Its view is 0 0 16 16.
var pixel16 = []shape{
	filled(tile, 0, 0, 16, 16, 3.5),
	stroked(frame, 2.5, 2.5, 8, 11, 2, 1),
	filled(unit, 4, 4, 5, 2, 0),
	filled(amber, 4, 7, 5, 2, 0),
	filled(unit, 4, 10, 5, 2, 0),
	line(amber, 13, 8, 14, 8, 2),
	line(amber, 12.3, 5.7, 13.7, 4.3, 1),
	line(amber, 12.3, 10.3, 13.7, 11.7, 1),
}

// render draws the mark at size by size pixels, averaging supersample²
// points per pixel.
func render(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	shapes, x0, y0, view := favicon, viewX, viewY, viewSize
	if size == 16 {
		shapes, x0, y0, view = pixel16, 0, 0, 16
	}
	step := view / float64(size*supersample)
	for py := range size {
		for px := range size {
			var r, g, b, n int
			for sy := range supersample {
				for sx := range supersample {
					x := x0 + (float64(px*supersample+sx)+0.5)*step
					y := y0 + (float64(py*supersample+sy)+0.5)*step
					for i := len(shapes) - 1; i >= 0; i-- {
						if shapes[i].inside(x, y) {
							c := shapes[i].color
							r, g, b, n = r+int(c.R), g+int(c.G), b+int(c.B), n+1
							break
						}
					}
				}
			}
			if n > 0 {
				const total = supersample * supersample
				img.SetNRGBA(px, py, color.NRGBA{uint8((r + n/2) / n), uint8((g + n/2) / n), uint8((b + n/2) / n), uint8((n*255 + total/2) / total)})
			}
		}
	}
	return img
}

// dib is one icon image as a 32-bit device-independent bitmap: the header
// (with twice the height, for the mask), the pixels bottom-up and the
// 1-bit transparency mask.
func dib(img *image.NRGBA) []byte {
	size := img.Rect.Dx()
	maskStride := (size + 31) / 32 * 4
	out := make([]byte, 40, 40+size*size*4+maskStride*size)
	le := binary.LittleEndian
	le.PutUint32(out[0:], 40)
	le.PutUint32(out[4:], uint32(size))
	le.PutUint32(out[8:], uint32(2*size))
	le.PutUint16(out[12:], 1)
	le.PutUint16(out[14:], 32)
	le.PutUint32(out[20:], uint32(size*size*4+maskStride*size))
	mask := make([]byte, maskStride*size)
	for row := range size {
		for x := range size {
			c := img.NRGBAAt(x, size-1-row)
			out = append(out, c.B, c.G, c.R, c.A)
			if c.A == 0 {
				mask[row*maskStride+x/8] |= 0x80 >> (x % 8)
			}
		}
	}
	return append(out, mask...)
}

// iconImage is one entry of an .ico file.
type iconImage struct {
	size int
	data []byte
}

// encodeICO draws the mark at each size: PNG at 256, bitmaps below, which
// every consumer of an icon reads.
func encodeICO(sizes []int) ([]byte, error) {
	images := make([]iconImage, 0, len(sizes))
	for _, size := range sizes {
		img := render(size)
		var data []byte
		if size >= 256 {
			var b bytes.Buffer
			if err := png.Encode(&b, img); err != nil {
				return nil, err
			}
			data = b.Bytes()
		} else {
			data = dib(img)
		}
		images = append(images, iconImage{size, data})
	}
	le := binary.LittleEndian
	out := make([]byte, 6+16*len(images))
	le.PutUint16(out[2:], 1)
	le.PutUint16(out[4:], uint16(len(images)))
	offset := len(out)
	for i, m := range images {
		e := out[6+16*i:]
		e[0], e[1] = byte(m.size), byte(m.size) // 256 is written as 0
		le.PutUint16(e[4:], 1)
		le.PutUint16(e[6:], 32)
		le.PutUint32(e[8:], uint32(len(m.data)))
		le.PutUint32(e[12:], uint32(offset))
		offset += len(m.data)
	}
	for _, m := range images {
		out = append(out, m.data...)
	}
	return out, nil
}

var errBadIcon = errors.New("not an icon file")

// parseICO reads an .ico file's images.
func parseICO(b []byte) ([]iconImage, error) {
	le := binary.LittleEndian
	if len(b) < 6 || le.Uint16(b) != 0 || le.Uint16(b[2:]) != 1 {
		return nil, errBadIcon
	}
	n := int(le.Uint16(b[4:]))
	if n == 0 || n > 64 || len(b) < 6+16*n {
		return nil, errBadIcon
	}
	images := make([]iconImage, 0, n)
	for i := range n {
		e := b[6+16*i:]
		size, offset := int(le.Uint32(e[8:])), int(le.Uint32(e[12:]))
		if size <= 0 || offset < 0 || offset > len(b) || size > len(b)-offset {
			return nil, errBadIcon
		}
		w := int(e[0])
		if w == 0 {
			w = 256
		}
		images = append(images, iconImage{w, b[offset : offset+size]})
	}
	return images, nil
}
