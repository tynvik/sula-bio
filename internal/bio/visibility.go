package bio

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	// VisibilitySchema is the schema identifier for PrivateRoot(eid)/visibility.json.
	VisibilitySchema   = "visibility@1"
	visibilityFileName = "visibility.json"
)

// VisibilityState controls whether an entity allows external cross-directory
// discovery or read-only queries. Persisted in PrivateRoot(eid)/visibility.json
// (mode 0600) so immutable bio.json and Git-tracked files are never modified.
type VisibilityState struct {
	Schema    string `json:"schema"`
	Hidden    bool   `json:"hidden"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// LoadVisibility reads PrivateRoot(eid)/visibility.json strictly read-only.
// Missing files default to visible (hidden=false). Any non-NotExist read error
// or malformed JSON fails closed (hidden=true) so unreadable/corrupt visibility
// state never exposes a hidden ledger.
func LoadVisibility(h *store.Home) VisibilityState {
	def := VisibilityState{Schema: VisibilitySchema, Hidden: false}
	closed := VisibilityState{Schema: VisibilitySchema, Hidden: true}
	if h == nil {
		return def
	}
	pr := h.PrivateRoot()
	if pr == nil {
		return def
	}
	raw, err := store.ReadRegularBounded(pr, visibilityFileName, 64<<10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return def
		}
		return closed
	}
	var st VisibilityState
	if json.Unmarshal(raw, &st) != nil {
		return closed
	}
	if st.Schema == "" {
		st.Schema = VisibilitySchema
	}
	return st
}

// IsHidden reports whether the entity's local private visibility state is hidden.
func IsHidden(h *store.Home) bool {
	return LoadVisibility(h).Hidden
}

// VisibilityPath returns the absolute path to PrivateRoot(eid)/visibility.json.
func VisibilityPath(h *store.Home) string {
	if h == nil || h.PrivatePath() == "" {
		return ""
	}
	return filepath.Join(h.PrivatePath(), visibilityFileName)
}

// SetVisibility atomically persists PrivateRoot(eid)/visibility.json with mode 0600
// without touching immutable bio.json or Git-tracked ledger files.
func SetVisibility(h *store.Home, hidden bool, now time.Time) (VisibilityState, bool, error) {
	if h == nil || h.PrivatePath() == "" {
		return VisibilityState{}, false, fail(ErrInvalidRequest, "entity private root is unavailable")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	prev := LoadVisibility(h)
	changed := prev.Hidden != hidden
	// Check if file already exists with matching state for idempotency.
	if !changed && prev.UpdatedAt != "" {
		if pr := h.PrivateRoot(); pr != nil {
			if _, err := pr.Lstat(visibilityFileName); err == nil {
				return prev, false, nil
			}
		}
	}
	// Verify PrivateRoot symlink safety and ensure directory exists (0700).
	if _, err := h.EnsurePrivateRoot(); err != nil {
		return VisibilityState{}, false, err
	}
	st := VisibilityState{
		Schema:    VisibilitySchema,
		Hidden:    hidden,
		UpdatedAt: now.UTC().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return VisibilityState{}, false, err
	}
	raw = append(raw, '\n')
	dst := filepath.Join(h.PrivatePath(), visibilityFileName)
	tmp, err := os.CreateTemp(h.PrivatePath(), ".tmp-visibility-*")
	if err != nil {
		return VisibilityState{}, false, err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return VisibilityState{}, false, err
	}
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrPermission) {
		_ = tmp.Close()
		return VisibilityState{}, false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return VisibilityState{}, false, err
	}
	if err := tmp.Close(); err != nil {
		return VisibilityState{}, false, err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return VisibilityState{}, false, err
	}
	cleanup = false
	return st, changed, nil
}
