package bio

import (
	"bytes"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/store"
)

// HasCRLF reports whether data contains Windows CRLF (\r\n) line endings.
func HasCRLF(data []byte) bool {
	return bytes.Contains(data, []byte("\r\n"))
}

// NormalizeCRLF replaces all \r\n sequences with canonical LF (\n).
func NormalizeCRLF(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

// CRLFHit records a truth-layer file on disk whose raw bytes contain CRLF
// (typically rewritten by Git core.autocrlf=true) and whether normalizing CRLF
// to LF passes full cryptographic SHA-256 / hash-chain validation.
type CRLFHit struct {
	RelPath  string
	Verified bool
	LFBytes  []byte
	RawBytes []byte
}

// ScanCRLFTruthFiles inspects Standard 1.0 truth-layer files and sessions for
// CRLF line endings and cryptographically verifies whether each file is cleanly
// recoverable to canonical LF.
func ScanCRLFTruthFiles(root *os.Root, cfg Config) []CRLFHit {
	var hits []CRLFHit
	checkFile := func(rel string, maxBytes int64, verify func([]byte) bool) {
		raw, err := store.ReadRegularBounded(root, rel, maxBytes)
		if err != nil || !HasCRLF(raw) {
			return
		}
		lf := NormalizeCRLF(raw)
		ok := verify(lf)
		h := CRLFHit{RelPath: rel, Verified: ok, RawBytes: raw}
		if ok {
			h.LFBytes = lf
		}
		hits = append(hits, h)
	}

	// 1. Standing laws DAG events (laws/events/<2hex>/*.json).
	if shards, err := readShard(root, "laws/events"); err == nil {
		for _, sh := range shards {
			if !shardName.MatchString(sh.Name()) || !sh.IsDir() {
				continue
			}
			files, err := readShard(root, path.Join("laws/events", sh.Name()))
			if err != nil {
				continue
			}
			for _, f := range files {
				if store.ClassifyEntryName(f.Name()) != store.EntryNormal || !strings.HasSuffix(f.Name(), ".json") {
					continue
				}
				rel := path.Join("laws/events", sh.Name(), f.Name())
				checkFile(rel, maxLawEvent, func(lf []byte) bool {
					w, err := ParseLawEventWrapper(lf)
					if err != nil {
						return false
					}
					_, err = EvaluateLawsDAG([]LawEventWrapper{w}, LawsVerifyOptions{ExpectedEID: cfg.EntityID})
					return err == nil
				})
			}
		}
	}

	// 2. Entries (entry@4 sharded).
	if entriesDir, err := root.Open("entries"); err == nil {
		items, _ := entriesDir.ReadDir(-1)
		entriesDir.Close()
		for _, item := range items {
			if !shardName.MatchString(item.Name()) || !item.IsDir() {
				continue
			}
			files, err := readShard(root, "entries/"+item.Name())
			if err != nil {
				continue
			}
			for _, f := range files {
				if store.ClassifyEntryName(f.Name()) != store.EntryNormal || !strings.HasSuffix(f.Name(), ".md") {
					continue
				}
				rel := path.Join("entries", item.Name(), f.Name())
				checkFile(rel, maxEntryBytes, func(lf []byte) bool {
					_, err := ParseEntryV4(lf, VerifyEntryV4Options{ExpectedEID: cfg.EntityID})
					return err == nil
				})
			}
		}
	}

	// 3. Proposals and decisions.
	for _, spec := range []struct {
		dir   string
		isDec bool
	}{
		{"proposals/items", false},
		{"proposals/decisions", true},
	} {
		if shards, err := readShard(root, spec.dir); err == nil {
			for _, shard := range shards {
				if !shardName.MatchString(shard.Name()) || !shard.IsDir() {
					continue
				}
				files, err := readShard(root, spec.dir+"/"+shard.Name())
				if err != nil {
					continue
				}
				for _, f := range files {
					if store.ClassifyEntryName(f.Name()) != store.EntryNormal || !strings.HasSuffix(f.Name(), ".md") {
						continue
					}
					rel := path.Join(spec.dir, shard.Name(), f.Name())
					if spec.isDec {
						checkFile(rel, maxProposal+8192, func(lf []byte) bool {
							d, err := parseDecisionStrict(lf)
							return err == nil && d.EntityID == cfg.EntityID
						})
					} else {
						checkFile(rel, maxProposal+8192, func(lf []byte) bool {
							p, err := parseProposalStrict(lf)
							return err == nil && p.EntityID == cfg.EntityID
						})
					}
				}
			}
		}
	}

	// 4. Sessions (session-turn@2).
	if sessFiles, err := scanSessionFilesMeta(root); err == nil {
		for _, sf := range sessFiles {
			sid := sf.SessionID
			checkFile(sf.RelPath, MaxSessionFileBytes+1, func(lf []byte) bool {
				_, err := parseSessionFileStrict(lf, cfg.EntityID, sid, VerifySessionV2Options{})
				return err == nil
			})
		}
	}

	slices.SortFunc(hits, func(a, b CRLFHit) int { return strings.Compare(a.RelPath, b.RelPath) })
	return hits
}
