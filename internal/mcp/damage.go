package mcp

import (
	"encoding/json"
	"fmt"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/route"
)

// damageError turns damage found while reading one ledger into the per-entity
// error used by group queries, so the merged result is marked incomplete even
// though the ledger's healthy records are still returned.
func damageError(handle, entityID, ledgerPath string) (bio.WorldEntityError, bool) {
	list := bio.SeriousDamage(ledgerPath)
	if len(list) == 0 {
		return bio.WorldEntityError{}, false
	}
	return bio.WorldEntityError{
		Handle:   handle,
		EntityID: entityID,
		Code:     list[0].Code,
		Message:  fmt.Sprintf("%s: %d damaged file(s) left out of this result; run sula-bio recover on that ledger", bio.WarnRecordDamaged, len(list)),
	}, true
}

// damageNotice returns a warning to attach to a successful single-ledger tool
// result. Group selectors already report damage per entity.
func (e *Engine) damageNotice(args json.RawMessage) string {
	if e.Profile() == route.Guard || len(bio.AllSeriousDamage()) == 0 {
		return ""
	}
	var common struct {
		Entity    string `json:"entity"`
		CWD       string `json:"cwd"`
		Workspace string `json:"workspace"`
	}
	if len(args) > 0 && json.Unmarshal(args, &common) != nil || common.Entity == "*" || common.Entity == "@peers" {
		return ""
	}
	cs, err := e.resolveCallSession(common.CWD, common.Workspace)
	if err != nil || cs.ambiguousHere {
		return ""
	}
	h, bound, err := cs.sess.BindRead(common.Entity)
	if err != nil {
		return ""
	}
	list := bio.SeriousDamage(h.Path())
	h.Close()
	if len(list) == 0 {
		return ""
	}
	if bound.RoleKind == "peer" {
		return fmt.Sprintf("%s: %d damaged file(s) in the peer ledger were left out of this result.", bio.WarnRecordDamaged, len(list))
	}
	return bio.FormatDamage(list)
}
