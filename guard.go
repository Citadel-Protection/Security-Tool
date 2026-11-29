package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	guardInterval  = 30 * time.Second
	guardTimeout   = 30 * time.Second
	maxGuardEvents = 60
)

// GuardVerdict is the overall protection posture that the background guard
// reports for this PC. It is deliberately coarse: one glance, one answer.
type GuardVerdict int

const (
	guardUnknown GuardVerdict = iota
	guardProtected
	guardAttention
	guardRisk
)

func (v GuardVerdict) String() string {
	switch v {
	case guardProtected:
		return "PROTECTED"
	case guardAttention:
		return "ATTENTION"
	case guardRisk:
		return "AT RISK"
	}
	return "UNKNOWN"
}

func guardColor(v GuardVerdict) byte {
	switch v {
	case guardProtected:
		return 7
	case guardAttention:
		return 12
	case guardRisk:
		return 10
	}
	return 8
}

func guardBar(v GuardVerdict) string {
	n := 2
	switch v {
	case guardProtected:
		n = 10
	case guardAttention:
		n = 6
	case guardRisk:
		n = 3
	}
	return strings.Repeat("#", n) + strings.Repeat("-", 10-n)
}

type GuardCheckState int

const (
	guardCheckOK GuardCheckState = iota
	guardCheckWarn
	guardCheckFail
	guardCheckUnknown
)

func guardCheckColor(s GuardCheckState) byte {
	switch s {
	case guardCheckOK:
		return 7
	case guardCheckWarn:
		return 12
	case guardCheckFail:
		return 10
	}
	return 8
}

// GuardCheck is one protection component that the guard watches.
type GuardCheck struct {
	ID     string
	Label  string
	State  GuardCheckState
	Text   string
	Detail string
}

// GuardIssue is one active protection problem. Fix describes the same
// problem once it is resolved, so the event log reads naturally.
type GuardIssue struct {
	Key  string
	Text string
	Fix  string
	Sev  Severity
}

// GuardEvent records a protection change, such as a protection switching off
// or signatures going stale. Events are raised only on transitions.
type GuardEvent struct {
	Time time.Time
	Sev  Severity
	Text string
}

type GuardStats struct {
	Checks       int
	LastCheck    time.Time
	LastDuration time.Duration
	NextCheck    time.Time
}

type GuardSnapshot struct {
	Running    bool
	Supported  bool
	Paused     bool
	Started    time.Time
	Verdict    GuardVerdict
	Checks     []GuardCheck
	Issues     []GuardIssue
	Events     []GuardEvent
	EventTotal int
	Stats      GuardStats
	Status     defenderStatus
	Err        string
}

// Guard watches the device's protection posture in the background. It polls
// Defender health on its own timer, independent of the visible screen, and
// raises an event when protection degrades or recovers.
type Guard struct {
	mu sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc

	running   bool
	supported bool
	paused    bool
	started   time.Time

	verdict GuardVerdict
	checks  []GuardCheck
	issues  map[string]GuardIssue
	events  []GuardEvent
	total   int
	stats   GuardStats
	status  defenderStatus
	err     string

	sample  func(context.Context) (*defenderStatus, error)
	refresh chan struct{}
}

func NewGuard() *Guard {
	return &Guard{
		supported: platformSupported(),
		issues:    map[string]GuardIssue{},
		sample:    readDefenderStatus,
		refresh:   make(chan struct{}, 1),
	}
}

func (g *Guard) Start() {
	g.mu.Lock()
	if g.running {
		g.mu.Unlock()
		return
	}
	g.started = time.Now()
	if !g.supported {
		g.err = "Background protection checks require Windows."
		g.verdict = guardUnknown
		g.addEventLocked(sevLow, "Background guard is unavailable on this platform")
		g.mu.Unlock()
		return
	}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	g.running = true
	g.mu.Unlock()

	go g.loop()
}

func (g *Guard) Stop() {
	g.mu.Lock()
	if g.cancel != nil {
		g.cancel()
	}
	g.running = false
	g.mu.Unlock()
}

func (g *Guard) SetPaused(paused bool) {
	g.mu.Lock()
	if g.paused == paused {
		g.mu.Unlock()
		return
	}
	g.paused = paused
	text := "Background guard resumed"
	if paused {
		text = "Background guard paused"
	}
	g.addEventLocked(sevLow, text)
	g.mu.Unlock()

	if !paused {
		g.Refresh()
	}
}

func (g *Guard) pausedNow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.paused
}

// Refresh asks the loop for an immediate check. The request is coalesced so a
// held key cannot queue a long series of PowerShell reads.
func (g *Guard) Refresh() {
	select {
	case g.refresh <- struct{}{}:
	default:
	}
}

func (g *Guard) loop() {
	g.checkOnce()

	ticker := time.NewTicker(guardInterval)
	defer ticker.Stop()
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-ticker.C:
			g.checkOnce()
		case <-g.refresh:
			g.checkOnce()
		}
	}
}

func (g *Guard) checkOnce() {
	g.mu.Lock()
	ctx := g.ctx
	paused := g.paused
	g.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || paused {
		return
	}

	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, guardTimeout)
	s, err := g.sample(cctx)
	cancel()
	if ctx.Err() != nil {
		return
	}
	if s == nil {
		s = &defenderStatus{}
	}
	if err != nil {
		s.Available = false
		s.Err = err.Error()
	} else if s.Err != "" && !s.Available {
		// The script reported a readable failure (for example, Defender is
		// not installed). Keep that message for the screen.
		s.Err = strings.TrimSpace(s.Err)
	}
	g.applyResult(s, start)
}

func (g *Guard) applyResult(s *defenderStatus, start time.Time) {
	verdict, checks, issues := evaluateGuard(s)
	now := time.Now()

	g.mu.Lock()
	defer g.mu.Unlock()

	first := g.stats.Checks == 0
	g.stats.Checks++
	g.stats.LastCheck = now
	g.stats.LastDuration = time.Since(start)
	g.stats.NextCheck = now.Add(guardInterval)
	g.verdict = verdict
	g.checks = checks
	if s != nil {
		g.status = *s
		g.err = strings.TrimSpace(s.Err)
	} else {
		g.err = "Protection status unavailable"
	}

	if first {
		sev := sevLow
		if verdict == guardRisk || verdict == guardUnknown {
			sev = sevMedium
		}
		g.addEventLocked(sev, "Background guard active: "+verdict.String())
	}

	prev := g.issues
	current := make(map[string]GuardIssue, len(issues))
	for _, is := range issues {
		current[is.Key] = is
		if _, ok := prev[is.Key]; !ok {
			g.addEventLocked(is.Sev, is.Text)
		}
	}
	for key, is := range prev {
		if _, ok := current[key]; !ok {
			g.addEventLocked(sevLow, "Resolved: "+is.Fix)
		}
	}
	g.issues = current
}

func (g *Guard) addEventLocked(sev Severity, text string) {
	ev := GuardEvent{Time: time.Now(), Sev: sev, Text: clip(text, 120)}
	g.events = append([]GuardEvent{ev}, g.events...)
	if len(g.events) > maxGuardEvents {
		g.events = g.events[:maxGuardEvents]
	}
	g.total++
}

func (g *Guard) Snapshot() GuardSnapshot {
	g.mu.Lock()
	defer g.mu.Unlock()

	checks := append([]GuardCheck(nil), g.checks...)
	events := append([]GuardEvent(nil), g.events...)
	issues := make([]GuardIssue, 0, len(g.issues))
	for _, is := range g.issues {
		issues = append(issues, is)
	}
	return GuardSnapshot{
		Running:    g.running,
		Supported:  g.supported,
		Paused:     g.paused,
		Started:    g.started,
		Verdict:    g.verdict,
		Checks:     checks,
		Issues:     issues,
		Events:     events,
		EventTotal: g.total,
		Stats:      g.stats,
		Status:     g.status,
		Err:        g.err,
	}
}

func defenderToggleState(s *defenderStatus, id string) (on bool, supported bool) {
	if s == nil {
		return false, false
	}
	for _, d := range s.Toggles {
		if d.ID == id {
			return d.On, d.Supported
		}
	}
	return false, false
}

// evaluateGuard turns one Defender reading into a verdict, the per-component
// check list, and the set of active issues. It is pure so the background
// decisions can be tested without touching Windows.
func evaluateGuard(s *defenderStatus) (GuardVerdict, []GuardCheck, []GuardIssue) {
	labels := []struct{ id, label string }{
		{"engine", "Defender engine"},
		{"realtime", "Real-time protection"},
		{"behavior", "Behavior monitoring"},
		{"ioav", "Download scanning"},
		{"nis", "Network inspection"},
		{"script", "Script scanning"},
		{"cloud", "Cloud protection"},
		{"signatures", "Signatures"},
	}

	if s == nil || !s.Available {
		checks := make([]GuardCheck, 0, len(labels))
		for _, l := range labels {
			checks = append(checks, GuardCheck{ID: l.id, Label: l.label, State: guardCheckUnknown, Text: "--"})
		}
		msg := "Protection status unavailable"
		if s != nil && s.Err != "" {
			msg += ": " + s.Err
		}
		issues := []GuardIssue{{
			Key:  "status",
			Text: msg,
			Fix:  "protection status is readable again",
			Sev:  sevHigh,
		}}
		return guardUnknown, checks, issues
	}

	checks := make([]GuardCheck, 0, len(labels))
	var issues []GuardIssue

	addCheck := func(id, label string, on, supported bool, failSev Severity) {
		c := GuardCheck{ID: id, Label: label, State: guardCheckUnknown, Text: "--"}
		switch {
		case supported && on:
			c.State, c.Text = guardCheckOK, "ON"
		case supported && !on:
			c.State, c.Text = guardCheckFail, "OFF"
			c.Detail = label + " is off"
			issues = append(issues, GuardIssue{
				Key:  id,
				Text: label + " is off",
				Fix:  label + " is back on",
				Sev:  failSev,
			})
		}
		checks = append(checks, c)
	}

	addCheck("engine", "Defender engine", s.Antivirus, true, sevHigh)
	for _, d := range []struct {
		id, label string
		sev       Severity
	}{
		{"realtime", "Real-time protection", sevHigh},
		{"behavior", "Behavior monitoring", sevMedium},
		{"ioav", "Download scanning", sevMedium},
		{"nis", "Network inspection", sevMedium},
		{"script", "Script scanning", sevMedium},
		{"cloud", "Cloud protection", sevLow},
	} {
		on, supported := defenderToggleState(s, d.id)
		addCheck(d.id, d.label, on, supported, d.sev)
	}

	sig := GuardCheck{ID: "signatures", Label: "Signatures", State: guardCheckUnknown, Text: "UNKNOWN"}
	switch {
	case s.SignatureAge < 0:
		issues = append(issues, GuardIssue{
			Key:  "signatures",
			Text: "Signature age is unknown",
			Fix:  "signature age is readable again",
			Sev:  sevMedium,
		})
	case s.SignatureAge > 7:
		days := int(s.SignatureAge + 0.5)
		sig.State = guardCheckFail
		sig.Text = fmt.Sprintf("%dd OLD", days)
		sig.Detail = fmt.Sprintf("Signatures are %d days old", days)
		issues = append(issues, GuardIssue{
			Key:  "signatures",
			Text: fmt.Sprintf("Signatures are %d days old", days),
			Fix:  "signatures are current",
			Sev:  sevHigh,
		})
	case s.SignatureAge > 3:
		days := int(s.SignatureAge + 0.5)
		sig.State = guardCheckWarn
		sig.Text = fmt.Sprintf("%dd OLD", days)
		sig.Detail = fmt.Sprintf("Signatures are %d days old", days)
		issues = append(issues, GuardIssue{
			Key:  "signatures",
			Text: fmt.Sprintf("Signatures are %d days old", days),
			Fix:  "signatures are current",
			Sev:  sevMedium,
		})
	default:
		sig.State, sig.Text = guardCheckOK, "CURRENT"
	}
	checks = append(checks, sig)

	fails, warns, critical := 0, 0, false
	for _, c := range checks {
		switch c.State {
		case guardCheckFail:
			fails++
		case guardCheckWarn:
			warns++
		}
		if c.State == guardCheckFail {
			for _, is := range issues {
				if is.Key == c.ID && is.Sev >= sevHigh {
					critical = true
				}
			}
		}
	}
	switch {
	case critical || fails >= 2:
		return guardRisk, checks, issues
	case fails == 1 || warns > 0:
		return guardAttention, checks, issues
	}
	return guardProtected, checks, issues
}
