package main

import "math"

// streakAt returns the brightness of one falling water trail at row r.
// The trail wraps around the bottom of the frame so every column keeps
// flowing for the whole intro.
func streakAt(r int, t, speed, trail, phase float64, height int) (float64, bool) {
	head := math.Mod(t*speed+phase, float64(height)+trail)
	d := head - float64(r)
	if d < 0 {
		d += float64(height) + trail
	}
	if d >= trail {
		return 0, false
	}
	if d < 1.0 {
		return 1.0, true
	}
	x := 1.0 - d/trail
	return 0.10 + 0.90*math.Pow(x, 1.7), false
}

// waterfallCell renders the waterfall intro inside the fixed 80x26 panel grid.
func (a *App) waterfallCell(c, r int, t float64) (rune, rgb, bool) {
	return a.waterfallCellAt(c, r, screenW, screenH, t)
}

// waterfallCellAt renders the waterfall across a frame of any size. The
// intro uses the full console window; the panel and previews use the fixed
// grid.
func (a *App) waterfallCellAt(c, r, width, height int, t float64) (rune, rgb, bool) {
	if t < waterStart || t > waterEnd {
		return 0, rgb{}, false
	}
	fade := smooth(waterStart, waterStart+0.30, t) * (1 - smooth(waterFadeStart, waterEnd, t))
	if fade <= 0.002 {
		return 0, rgb{}, false
	}

	hcol := hash(c, 0, 911)
	speed1 := 7.0 + 9.0*rand01(hcol)
	trail1 := 9.0 + 12.0*rand01(hcol>>8)
	phase1 := 220.0 * rand01(hcol>>16)

	lum, head := streakAt(r, t, speed1, trail1, phase1, height)
	if lum <= 0 {
		// A second, slower sheet gives the fall some depth.
		lum2, head2 := streakAt(r, t, 3.5+4.0*rand01(hcol>>4), 4.0+7.0*rand01(hcol>>12), 190.0*rand01(hcol>>20), height)
		if lum2 > 0 {
			lum = lum2 * 0.36
			head = head2
		}
	}

	// Sparse spray outside the trails, plus a soft basin at the bottom.
	if lum <= 0 {
		hs := hash(c, r, int(t*7)+301)
		if rand01(hs) < 0.045 {
			lum = 0.10 + 0.12*rand01(hs>>9)
		} else if r >= height-2 && rand01(hs>>5) < 0.26 && t < waterFadeStart+0.5 {
			lum = 0.08 + 0.10*math.Abs(math.Sin(t*2.2+float64(c)*0.33))
		} else {
			return 0, rgb{}, false
		}
	}

	tk := int(t * 11)
	h := hash(c, r, tk+71)
	if rand01(hash(c, r, tk+17)) < 0.10 && !head {
		return 0, rgb{}, false
	}

	var ch rune
	if r >= height-2 && !head {
		ch = '~'
	} else {
		ch = glyph(lum, h)
	}

	var cr, cg, cb float64
	if head {
		cr, cg, cb = 215, 255, 246
	} else {
		cr = 35 + 95*lum
		cg = 135 + 115*lum
		cb = 125 + 110*lum
	}
	// Water gains a little strength toward the bottom of the frame.
	depth := 0.88 + 0.12*float64(r)/float64(height)
	k := fade * (0.35 + 0.65*lum) * depth
	return ch, rgb{cr * k, cg * k, cb * k}, true
}
