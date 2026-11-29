package main

import "math"

// Intro and UI timeline (seconds).
const (
	waterStart     = 0.0
	waterFadeStart = 2.5
	waterEnd       = 3.6

	eyeFadeStart = 1.8
	eyeFadeEnd   = 3.2

	openStart = 2.0
	openEnd   = 4.8

	dissStart = 5.5
	dissEnd   = 6.7
	textStart = 6.5
	textStep  = 0.1

	uiStart = 8.7
	uiEnd   = 9.9
	readyAt = 10.5
)

const (
	eyeTextRow1 = 12
	eyeTextRow2 = 14
)

// letterAt reports which letters of the D R I F T / P R O T E C T O R
// wordmark belong at a screen cell. The index drives the decode timing.
func letterAt(c, r int) (int, rune, bool) {
	c1 := screenW/2 - len(titleLine1)/2
	c2 := screenW/2 - len(titleLine2)/2
	if r == eyeTextRow1 && c >= c1 && c < c1+len(titleLine1) {
		ch := rune(titleLine1[c-c1])
		if ch != ' ' {
			return (c - c1) / 2, ch, true
		}
	}
	if r == eyeTextRow2 && c >= c2 && c < c2+len(titleLine2) {
		ch := rune(titleLine2[c-c2])
		if ch != ' ' {
			return 5 + (c-c2)/2, ch, true
		}
	}
	return -1, 0, false
}

func (a *App) eyeCell(c, r int, t float64) (rune, rgb, bool) {
	hw := float64(screenW) / 2.0
	u := (float64(c) + 0.5 - hw) / hw
	v := (float64(r) + 0.5 - float64(screenH)/2.0) * 2.0 / hw
	ea, eb, er := 1.0, 0.65, 0.16
	qx := math.Abs(u) - (ea - er)
	qy := math.Abs(v) - (eb - er)
	dist := math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - er
	if dist > 0 {
		return 0, rgb{}, false
	}

	g := smooth(eyeFadeStart, eyeFadeEnd, t) * (1 - smooth(a.exitT+3.6, a.exitT+4.5, t))
	o := smooth(openStart, openEnd, t) * (1 - smooth(a.exitT+2.4, a.exitT+3.8, t))
	if g <= 0.012 || o <= 0.001 {
		return 0, rgb{}, false
	}

	look := 1 - smooth(4.6, 5.4, t)
	iu := 0.05 * math.Sin(t*0.8) * smooth(3.4, 4.6, t) * look
	iv := 0.025 + 0.015*math.Sin(t*1.1)*look
	p := 0.15 + 0.012*math.Sin(t*2.3)*look + smooth(dissStart, dissEnd, t)*0.18*(1-smooth(a.exitT+1.2, a.exitT+2.0, t))
	R := 0.5

	cr := rand01(hash(c, r, 7))
	flick := 0
	if cr < 0.06 {
		flick = int(t*5 + cr*50)
	}
	h := hash(c, r, flick)
	n := rand01(h >> 3)
	hh := o * 0.62 * math.Pow(math.Max(0, 1-u*u), 0.75)
	av := math.Abs(v)
	dimEye := 1 - 0.35*smooth(6.6, 7.6, t)*(1-smooth(a.exitT+1.5, a.exitT+2.5, t))

	// Sclera / eye surface.
	if av >= hh {
		lum := 0.08 + 0.05*n
		dd := av - hh
		if o > 0.01 && dd < 0.045 {
			lum += 0.35 * (1 - dd/0.045)
		}
		kl := g * dimEye
		return glyph(lum, h), rgb{lum * 225 * kl, lum * 205 * kl, lum * 200 * kl}, true
	}

	// The pupil opens into the interface panel.
	if t >= uiStart && t < a.exitT+2.0 {
		mo := smooth(uiStart, uiEnd, t) * (1 - smooth(a.exitT, a.exitT+1.2, t))
		rc := 13.2 - smooth(a.exitT+1.2, a.exitT+2.0, t)*7.2
		hx := rc + (27.0-rc)*mo
		hy := rc + (19.5-rc)*mo
		rad := rc + (1.0-rc)*mo
		px := math.Abs(float64(c) + 0.5 - 40.0)
		py := math.Abs(float64(r)+0.5-13.5) * 2.0
		qx2 := px - (hx - rad)
		qy2 := py - (hy - rad)
		sdf := math.Hypot(math.Max(qx2, 0), math.Max(qy2, 0)) + math.Min(math.Max(qx2, qy2), 0) - rad
		if sdf < 0 {
			return a.panelCell(c, r, t, g)
		}
	}

	e := 1 - av/hh
	sc := (0.42 + 0.55*smooth(0, 0.5, e)) * (1 - 0.5*math.Pow(math.Abs(u), 3))
	cR := sc * 240
	cG := sc * 232
	cB := sc * 225
	L := sc

	dx := u - iu
	dy := v - iv
	d := math.Hypot(dx, dy)
	kk := d / R

	if kk < 1 {
		ang := math.Atan2(dy, dx)
		fib := 0.5 + 0.5*math.Sin(ang*26+3*math.Sin(ang*5))
		m := 1.05 - 0.55*kk
		if kk > 0.85 {
			m *= 1 - (kk-0.85)/0.15*0.8
		}
		m *= 0.75 + 0.4*fib
		m *= 0.6 + 0.4*smooth(0, 0.25, e)
		cR = m * 240
		cG = m * 135
		cB = m * 60
		L = m

		hd := math.Hypot(u-(iu-0.12), v-(iv-0.12))
		if hd < 0.045 {
			w := 1 - hd/0.045
			cR += (255 - cR) * w
			cG += (250 - cG) * w
			cB += (240 - cB) * w
			L = math.Max(L, w)
		}

		// Pupil: contains the wordmark and the dissolve rain.
		if d < p {
			cR, cG, cB, L = 4, 3, 3, 0.05
			if t >= dissStart && t < uiStart {
				if idx, lc, ok := letterAt(c, r); ok && t >= textStart {
					if t < textStart+float64(idx)*textStep {
						q1 := 0.6 + 0.4*n
						return glyph(0.9, h), rgb{110 * q1 * g, 255 * q1 * g, 215 * q1 * g}, true
					}
					pulse := 0.9 + 0.1*math.Sin(t*6+float64(idx))
					return lc, rgb{120 * pulse * g, 255 * pulse * g, 215 * pulse * g}, true
				}
				sp := smooth(dissStart, dissStart+0.6, t)*(1-smooth(dissEnd, 8.0, t))*0.55 +
					0.03*smooth(8.0, 8.4, t)
				tk := int(t * 14)
				rr2 := rand01(hash(c, r, tk+99))
				if rr2 < sp {
					q2 := 0.5 + 0.5*rand01(hash(c, r, tk+5))
					return glyph(0.9, hash(c, r, tk)), rgb{150 * q2 * g, 255 * q2 * g, 235 * q2 * g}, true
				}
			}
			return glyph(L, h), rgb{cR * g, cG * g, cB * g}, true
		}
		return glyph(L, h), rgb{cR * g, cG * g, cB * g}, true
	}

	k2 := g * dimEye
	return glyph(L, h), rgb{cR * k2, cG * k2, cB * k2}, true
}
