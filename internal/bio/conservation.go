package bio

import (
	"fmt"
	"slices"
	"strings"
)

// Disposition records the exact fate of one activated candidate node.
type Disposition uint8

const (
	DispUnset Disposition = iota
	DispShown
	DispFolded
	DispSuperseded
	DispWithheld
)

// Conservation accounts for every activated candidate node after global fold
// and before trust filtering. Check() enforces exact conservation.
type Conservation struct {
	Activated  int            `json:"activated"`
	Shown      int            `json:"shown"`
	Folded     int            `json:"folded"`
	Superseded int            `json:"superseded"`
	Withheld   int            `json:"withheld"`
	WithheldBy map[string]int `json:"withheld_by,omitempty"`
}

// AddWithheld increments Withheld and records its reason code.
func (c *Conservation) AddWithheld(reason string) {
	if reason == "" {
		reason = "other"
	}
	c.Withheld++
	if c.WithheldBy == nil {
		c.WithheldBy = map[string]int{}
	}
	c.WithheldBy[reason]++
}

// Check returns a non-nil error unless every count is non-negative,
// Shown + Folded + Superseded + Withheld == Activated, and WithheldBy sums to Withheld.
func (c Conservation) Check() error {
	if c.Activated < 0 || c.Shown < 0 || c.Folded < 0 || c.Superseded < 0 || c.Withheld < 0 {
		return fail("E_INTERNAL", fmt.Sprintf("conservation has negative count: %+v", c))
	}
	sum := c.Shown + c.Folded + c.Superseded + c.Withheld
	if sum != c.Activated {
		return fail("E_INTERNAL", fmt.Sprintf("conservation imbalance: activated=%d != shown(%d)+folded(%d)+superseded(%d)+withheld(%d)=%d",
			c.Activated, c.Shown, c.Folded, c.Superseded, c.Withheld, sum))
	}
	wbSum := 0
	for k, v := range c.WithheldBy {
		if v < 0 {
			return fail("E_INTERNAL", fmt.Sprintf("conservation negative withheld_by[%q]=%d", k, v))
		}
		wbSum += v
	}
	if c.Withheld > 0 && wbSum != c.Withheld {
		return fail("E_INTERNAL", fmt.Sprintf("conservation withheld_by sum=%d != withheld=%d", wbSum, c.Withheld))
	}
	if c.Withheld == 0 && wbSum != 0 {
		return fail("E_INTERNAL", fmt.Sprintf("conservation withheld=0 but withheld_by sum=%d", wbSum))
	}
	return nil
}

// FormatLedgerLine renders the exact P0.5 ASCII LEDGER chrome line with sorted WithheldBy keys.
func (c Conservation) FormatLedgerLine() string {
	base := fmt.Sprintf("LEDGER activated %d = shown %d + folded %d + superseded %d + withheld %d",
		c.Activated, c.Shown, c.Folded, c.Superseded, c.Withheld)
	if c.Withheld == 0 || len(c.WithheldBy) == 0 {
		return base
	}
	keys := make([]string, 0, len(c.WithheldBy))
	for k, v := range c.WithheldBy {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return base
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, c.WithheldBy[k]))
	}
	return base + " (" + strings.Join(parts, ", ") + ")"
}

// PlaneWarning reports when an entire plane (e.g. sessions) had activated items
// that were all removed by a filter.
type PlaneWarning struct {
	Plane  string `json:"plane"`
	Filter string `json:"filter"`
	Items  int    `json:"items"`
	Hint   string `json:"hint,omitempty"`
}

// FormatLine renders the exact P0.5 ASCII WARNING chrome line.
func (w PlaneWarning) FormatLine() string {
	line := fmt.Sprintf("WARNING plane=%s removed by filter=%s items=%d", w.Plane, w.Filter, w.Items)
	if w.Hint != "" {
		line += "; " + w.Hint
	}
	return line
}

// FormatPasteLine renders the exact P0.5 ASCII PASTE chrome line.
func FormatPasteLine(spans int) string {
	if spans <= 0 {
		return ""
	}
	return fmt.Sprintf("PASTE spans=%d", spans)
}

// FormatNotSearchedLine renders the exact P0.3 ASCII NOT SEARCHED chrome line.
func FormatNotSearchedLine(sessions int, reason string) string {
	if sessions <= 0 {
		return ""
	}
	if reason == "" {
		reason = "index-stale"
	}
	return fmt.Sprintf("NOT SEARCHED sessions=%d reason=%s", sessions, reason)
}
