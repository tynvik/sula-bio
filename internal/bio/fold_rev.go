package bio

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
)

// FoldRev is the current L2 slot-folding semantics revision.
// Rev 2 decouples KeyDSU from concept.alias.*, eliminates KeyGiven<->SubjectKey
// global bridging (R5), and resolves historical key_by="canon" entries via slotKeyOf.
const FoldRev = 2

// slotSemantics parameterizes key resolution and DSU construction so folddiff
// tooling (build tag folddiff) can deterministically compare FoldRev=1 vs FoldRev=2
// on the exact same in-memory ledger snapshot without polluting production code.
type slotSemantics struct {
	Rev   int
	KeyOf func(EntryV4, AmendOverlay) string
	DSU   func([]EntryV4, AmendOverlay) *KeyDSU
}

func defaultSlotSemantics() slotSemantics {
	return slotSemantics{
		Rev:   FoldRev,
		KeyOf: slotKeyOf,
		DSU:   BuildKeyDSU,
	}
}

// slotAttrSynonymsDigest computes a deterministic SHA-256 hex digest of the
// slotAttrSynonyms table. A golden test locks this digest to FoldRev so any
// synonym-table change that alters folding semantics must bump FoldRev.
func slotAttrSynonymsDigest() string {
	keys := make([]string, 0, len(slotAttrSynonyms))
	for k := range slotAttrSynonyms {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%s=%s\n", k, slotAttrSynonyms[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}
