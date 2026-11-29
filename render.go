package main

import (
	"math"
	"strconv"
	"unicode/utf8"
)

const (
	screenW = 80
	screenH = 26

	toastRow = 2
)

const (
	dimGlyphs  = ".,:;'`-_~"
	midGlyphs  = "abcdefghijklmnopqrstuvwxyz0123456789"
	brightGlys = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#@%&"

	titleLine1 = "C I T A D E L"
	titleLine2 = "P R O T E C T I O N"
)

type rgb struct {
	r float64
	g float64
	b float64
}

func smooth(a, b, x float64) float64 {
	if b == a {
		if x < a {
			return 0
		}
		return 1
	}
	s := (x - a) / (b - a)
	if s < 0 {
		s = 0
	} else if s > 1 {
		s = 1
	}
	return s * s * (3 - 2*s)
}

func hash(c, r, k int) uint32 {
	h := uint32(c)*374761393 + uint32(r)*668265263 + uint32(k)*2147483647
	h = (h ^ (h >> 13)) * 1274126177
	h ^= h >> 16
	return h
}

func rand01(h uint32) float64 {
	return float64(h&0xFFFF) / 65536.0
}

func glyph(lum float64, h uint32) rune {
	var set string
	switch {
	case lum < 0.22:
		set = dimGlyphs
	case lum < 0.55:
		set = midGlyphs
	default:
		set = brightGlys
	}
	return rune(set[int((h>>8)%uint32(len(set)))])
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func quant(v float64) int {
	if v < 0 {
		v = 0
	} else if v > 255 {
		v = 255
	}
	x := int(v)
	return (x >> 3) << 3
}

func kindColor(kind byte, t float64, c int) rgb {
	switch kind {
	case 1:
		return rgb{70, 190, 165}
	case 2:
		pu := 0.88 + 0.12*math.Sin(t*3+float64(c)*0.3)
		return rgb{130 * pu, 255 * pu, 220 * pu}
	case 3:
		return rgb{110, 200, 185}
	case 4:
		return rgb{255, 185, 85}
	case 5:
		return rgb{205, 235, 228}
	case 6:
		return rgb{255, 235, 150}
	case 7:
		return rgb{120, 255, 200}
	case 8:
		return rgb{95, 150, 140}
	case 10:
		return rgb{255, 92, 92}
	case 11:
		return rgb{255, 154, 66}
	case 12:
		return rgb{255, 210, 96}
	case 13:
		return rgb{96, 214, 255}
	case 14:
		return rgb{240, 255, 250}
	default:
		return rgb{190, 240, 225}
	}
}

// cell resolves the final glyph and color for one screen position.
func (a *App) cell(c, r int, t float64) (rune, rgb) {
	if t >= uiStart && r == toastRow {
		if ch, col, ok := a.toastCell(c, r, t); ok {
			return ch, col
		}
	}

	// The persistent status bar lives outside the panel and is repainted
	// directly so it stays visible on every screen.
	if t >= uiStart && (r == statusRow1 || r == statusRow2) {
		if ch := a.grid[r][c]; ch != 0 {
			col := kindColor(a.kind[r][c], t, c)
			return ch, col
		}
	}

	// The panel is wider and taller than the eye, so it is composited over
	// the full screen rather than only where the eye geometry exists.
	if a.state != stExit && t >= uiStart {
		if ch, col, ok := a.panelExpandedCell(c, r, t); ok {
			return ch, col
		}
	}

	ch, col, drawn := a.eyeCell(c, r, t)
	if drawn && ch != ' ' {
		return ch, col
	}
	if ch2, col2, ok := a.waterfallCell(c, r, t); ok {
		return ch2, col2
	}
	return ch, col
}

func (a *App) toastCell(c, r int, t float64) (rune, rgb, bool) {
	if t >= a.toastUntil || a.toastText == "" {
		return 0, rgb{}, false
	}
	label := "ALERT"
	switch a.toastSev {
	case sevCritical:
		label = "CRITICAL"
	case sevHigh:
		label = "HIGH"
	case sevMedium:
		label = "MEDIUM"
	case sevLow:
		label = "LOW"
	}
	line := " [" + label + "] " + a.toastText
	runes := []rune(line)
	max := screenW - 4
	if len(runes) > max {
		runes = runes[:max]
	}
	start := 2
	idx := c - start
	if idx < 0 || idx >= len(runes) {
		return 0, rgb{}, false
	}
	kind := byte(13)
	switch a.toastSev {
	case sevCritical:
		kind = 10
	case sevHigh:
		kind = 11
	case sevMedium:
		kind = 12
	}
	col := kindColor(kind, t, c)
	pulse := 0.8 + 0.2*math.Sin(t*4)
	return runes[idx], rgb{col.r * pulse, col.g * pulse, col.b * pulse}, true
}

func (a *App) frame(t float64) []byte {
	return a.renderFrame(screenH, screenW, a.left, a.top, t, a.cell)
}

// introFrame paints the waterfall and eye across the whole console window
// instead of only the fixed panel grid.
func (a *App) introFrame(t float64) []byte {
	return a.renderFrame(a.height, a.width, 0, 0, t, a.introCell)
}

func (a *App) introCell(c, r int, t float64) (rune, rgb) {
	// The eye stays on the fixed panel grid, centered in the window, while
	// the water fills every column and row around it.
	gc, gr := c-a.left, r-a.top
	if gc >= 0 && gc < screenW && gr >= 0 && gr < screenH {
		if ch, col, drawn := a.eyeCell(gc, gr, t); drawn && ch != ' ' {
			return ch, col
		}
	}
	if ch, col, ok := a.waterfallCellAt(c, r, a.width, a.height, t); ok {
		return ch, col
	}
	return 0, rgb{}
}

func (a *App) renderFrame(rows, cols, left, top int, t float64, cellAt func(c, r int, t float64) (rune, rgb)) []byte {
	buf := make([]byte, 0, rows*cols*2)
	lastColor := -1

	for r := 0; r < rows; r++ {
		buf = append(buf, '\x1b', '[')
		buf = strconv.AppendInt(buf, int64(top+r+1), 10)
		buf = append(buf, ';')
		buf = strconv.AppendInt(buf, int64(left+1), 10)
		buf = append(buf, 'H')

		for c := 0; c < cols; c++ {
			ch, col := cellAt(c, r, t)
			if ch == 0 {
				ch = ' '
			}
			if ch != ' ' {
				qr, qg, qb := quant(col.r), quant(col.g), quant(col.b)
				key := (qr << 16) | (qg << 8) | qb
				if key != lastColor {
					buf = append(buf, '\x1b', '[', '3', '8', ';', '2', ';')
					buf = strconv.AppendInt(buf, int64(qr), 10)
					buf = append(buf, ';')
					buf = strconv.AppendInt(buf, int64(qg), 10)
					buf = append(buf, ';')
					buf = strconv.AppendInt(buf, int64(qb), 10)
					buf = append(buf, 'm')
					lastColor = key
				}
			}
			if ch < utf8.RuneSelf {
				buf = append(buf, byte(ch))
			} else {
				buf = utf8.AppendRune(buf, ch)
			}
		}
	}
	return buf
}
