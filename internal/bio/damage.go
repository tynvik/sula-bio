package bio

import (
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/tynvik/sula-bio/internal/store"
)

// WarnRecordDamaged marks ledger files that exist but failed verification.
// Readers leave them out and keep serving every healthy record (SPEC-1.0 §5.8).
const WarnRecordDamaged = "W_RECORD_DAMAGED"

// WarnStrayFile marks files inside entries/ that are not records.
const WarnStrayFile = "W_STRAY_FILE"

// DamagedRecord describes one ledger file excluded from a read.
type DamagedRecord struct {
	Plane   string `json:"plane"` // entries | laws | sessions
	RelPath string `json:"rel_path"`
	ID      string `json:"id,omitempty"`
	Code    string `json:"code"`
	Reason  string `json:"reason"`
	// Affects lists records the damaged one claimed to replace. Its links are
	// unverified, so those older records may show up as current again.
	Affects []string `json:"affects,omitempty"`
}

// Serious reports whether the finding means ledger content is unavailable, as
// opposed to a harmless extra file.
func (d DamagedRecord) Serious() bool { return d.Code != WarnStrayFile }

func (d DamagedRecord) String() string {
	return fmt.Sprintf("%s: %s: %s", d.RelPath, d.Code, d.Reason)
}

var (
	damageMu  sync.Mutex
	damageLog = map[string]map[string][]DamagedRecord{} // canonical ledger path -> plane -> findings
)

func noteDamage(h *store.Home, plane string, found []DamagedRecord) {
	if h == nil {
		return
	}
	key := store.CanonicalPath(h.Path())
	damageMu.Lock()
	defer damageMu.Unlock()
	if len(found) == 0 {
		delete(damageLog[key], plane)
		if len(damageLog[key]) == 0 {
			delete(damageLog, key)
		}
		return
	}
	if damageLog[key] == nil {
		damageLog[key] = map[string][]DamagedRecord{}
	}
	damageLog[key][plane] = slices.Clone(found)
}

func currentDamage(h *store.Home, plane string) []DamagedRecord {
	if h == nil {
		return nil
	}
	damageMu.Lock()
	defer damageMu.Unlock()
	return slices.Clone(damageLog[store.CanonicalPath(h.Path())][plane])
}

// noteSessionDamage records damaged sessions, adding those the catalog marked
// when it was built: blanked turns match no query, so they are never candidates.
// Without a catalog it keeps what building one just recorded.
func noteSessionDamage(h *store.Home, cat *SessionCatalog, damage []DamagedRecord) {
	if cat == nil {
		for _, d := range currentDamage(h, "sessions") {
			if !slices.ContainsFunc(damage, func(o DamagedRecord) bool { return o.RelPath == d.RelPath }) {
				damage = append(damage, d)
			}
		}
	} else {
		for _, se := range cat.Sessions {
			if se.Damaged > 0 && !slices.ContainsFunc(damage, func(d DamagedRecord) bool { return d.RelPath == se.RelPath }) {
				damage = append(damage, DamagedRecord{Plane: "sessions", RelPath: se.RelPath, ID: se.SessionID, Code: ErrSessionCorrupt, Reason: fmt.Sprintf("%d damaged turn(s)", se.Damaged)})
			}
		}
	}
	noteDamage(h, "sessions", damage)
}

// SeriousDamage returns the serious findings recorded by the latest reads of
// the ledger at ledgerPath in this process.
func SeriousDamage(ledgerPath string) []DamagedRecord {
	damageMu.Lock()
	defer damageMu.Unlock()
	return collectSerious(damageLog[store.CanonicalPath(ledgerPath)])
}

// AllSeriousDamage returns serious findings for every ledger read by this
// process, keyed by ledger path.
func AllSeriousDamage() map[string][]DamagedRecord {
	damageMu.Lock()
	defer damageMu.Unlock()
	out := map[string][]DamagedRecord{}
	for p, planes := range damageLog {
		if list := collectSerious(planes); len(list) > 0 {
			out[p] = list
		}
	}
	return out
}

func collectSerious(planes map[string][]DamagedRecord) []DamagedRecord {
	var out []DamagedRecord
	for _, list := range planes {
		for _, d := range list {
			if d.Serious() {
				out = append(out, d)
			}
		}
	}
	slices.SortFunc(out, func(a, b DamagedRecord) int { return strings.Compare(a.RelPath, b.RelPath) })
	return out
}

// FormatDamage renders a short warning for people and agents.
func FormatDamage(list []DamagedRecord) string {
	if len(list) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d damaged file(s) left out; everything else is shown. Run `sula-bio recover` to restore them from the private journal.\n", WarnRecordDamaged, len(list))
	affected := 0
	for i, d := range list {
		affected += len(d.Affects)
		if i < 5 {
			fmt.Fprintf(&b, "  - %s\n", d)
		}
	}
	if len(list) > 5 {
		fmt.Fprintf(&b, "  +%d more (sula-bio doctor lists all)\n", len(list)-5)
	}
	if affected > 0 {
		fmt.Fprintf(&b, "  caution: %d older record(s) they replaced may appear as current until restored\n", affected)
	}
	return b.String()
}

// isolatableErr reports whether err condemns a single file rather than the
// whole read. Unsupported critical extensions stay fatal: the file is intact
// and says this version must not interpret it. Resource and lifecycle errors
// (too many open files, cancellation, a file vanishing mid-scan) stay fatal so
// a sick process never misreports healthy records as damaged.
func isolatableErr(err error) bool {
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return false
	}
	if errors.Is(err, syscall.EIO) {
		return true
	}
	var be *Error
	var se *store.Error
	if !errors.As(err, &be) && !errors.As(err, &se) {
		return strings.HasPrefix(err.Error(), ErrBudget+":")
	}
	switch ErrorPayload(err).Code {
	case ErrUnsupportedCrit, ErrUnsupportedCritWrite, ErrFormatTooOld, ErrFormatTooNew, ErrFormatInvalid:
		return false
	}
	return true
}

var looseIDRe = regexp.MustCompile(`k-[0-9a-f]{64}`)

func damagedEntry(rel string, raw []byte, err error) DamagedRecord {
	p := ErrorPayload(err)
	d := DamagedRecord{Plane: "entries", RelPath: rel, ID: looseIDRe.FindString(path.Base(rel)), Code: p.Code, Reason: p.Message}
	if p.Code == "" {
		d.Code, d.Reason = ErrCorruptEntry, err.Error()
	}
	hdr, _, _ := strings.Cut(string(raw), "\n---\n\n")
	for line := range strings.SplitSeq(hdr, "\n") {
		k, v, ok := strings.Cut(line, ": ")
		if ok && (k == "supersedes" || k == "resolves" || k == "additional_parents") {
			for _, id := range looseIDRe.FindAllString(v, -1) {
				if id != d.ID && !slices.Contains(d.Affects, id) {
					d.Affects = append(d.Affects, id)
				}
			}
		}
	}
	return d
}

// strayEntryFile classifies a non-canonical .md file inside entries/. A name
// that still carries a record ID with no canonical file of its own is a renamed
// record, not clutter.
func strayEntryFile(rel string, canonicalIDs map[string]bool) DamagedRecord {
	id := looseIDRe.FindString(path.Base(rel))
	if id != "" && !canonicalIDs[id] {
		return DamagedRecord{Plane: "entries", RelPath: rel, ID: id, Code: ErrCorruptEntry, Reason: "record file was renamed"}
	}
	return DamagedRecord{Plane: "entries", RelPath: rel, ID: id, Code: WarnStrayFile, Reason: "not a record file; ignored"}
}

func withRecordPath(err error, rel string) error {
	p := ErrorPayload(err)
	if p == nil || p.Code == "" {
		return fmt.Errorf("%s: %w", rel, err)
	}
	det := map[string]any{"rel_path": rel}
	for k, v := range p.Detail {
		det[k] = v
	}
	return &Error{Code: p.Code, Message: p.Message, Detail: det}
}
