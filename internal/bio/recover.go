package bio

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tynvik/sula-bio/internal/store"
)

const identityCopyDir = "identity"

// RepairReport summarizes RepairDamage.
type RepairReport struct {
	Restored      []string        `json:"restored"`
	Unrecoverable []DamagedRecord `json:"unrecoverable,omitempty"`
	Mirrored      int             `json:"mirrored"`
}

// ledgerScan is one full from-disk verification of the shared plane.
type ledgerScan struct {
	healthy []store.BulkFile
	damage  []DamagedRecord
}

func scanLedger(h *store.Home, cfg Config) (ledgerScan, VerifyEntryV4Options, error) {
	root := h.Root()
	var scan ledgerScan
	tombstones, err := LoadErasuresForEntity(root, h.PrivateRoot(), cfg.EntityID, cfg.ActiveControllers(), cfg.ControllerPubKeys())
	if err != nil {
		return scan, VerifyEntryV4Options{}, err
	}
	if tombstones == nil {
		tombstones = []ErasureV1{}
	}
	opts := entryVerifyOptions(root, cfg)
	opts.Tombstones = tombstones
	entries, damage, err := EnumerateEntriesReport(root, opts)
	if err != nil {
		return scan, opts, err
	}
	laws, lawDamage, err := ScanLawEvents(root, cfg.EntityID)
	if err != nil {
		return scan, opts, err
	}
	scan.damage = append(damage, lawDamage...)
	rels := make([]string, 0, len(entries)+len(laws))
	for _, e := range entries {
		rels = append(rels, e.RelPath)
	}
	for _, w := range laws {
		rels = append(rels, w.RelPath)
	}
	for _, rel := range rels {
		raw, err := store.ReadRegularBounded(root, rel, maxEntryBytes)
		if err != nil {
			return scan, opts, withRecordPath(err, rel)
		}
		if HasCRLF(raw) && strings.HasPrefix(rel, "entries/") {
			raw = NormalizeCRLF(raw)
		}
		scan.healthy = append(scan.healthy, store.BulkFile{Rel: rel, Data: raw})
	}
	return scan, opts, nil
}

// RepairDamage restores damaged records from verified private journal copies,
// then adds a journal copy for every healthy record that has none, so the next
// damaged file can be restored too. Nothing is written unless it verifies as
// the exact original record, and purged records are never brought back.
func (s *Service) RepairDamage(ctx context.Context, h *store.Home, cfg Config) (RepairReport, error) {
	return s.repairLedger(ctx, h, cfg, true)
}

// ProtectRecords only adds the missing journal copies. It never touches a
// damaged file, because restoring one is an explicit step (SPEC-1.0 §3.4).
func (s *Service) ProtectRecords(ctx context.Context, h *store.Home, cfg Config) (int, error) {
	rep, err := s.repairLedger(ctx, h, cfg, false)
	return rep.Mirrored, err
}

func (s *Service) repairLedger(ctx context.Context, h *store.Home, cfg Config, restore bool) (RepairReport, error) {
	var rep RepairReport
	if hasPurgeInProgressMarker(h) {
		return rep, fail(ErrPurgeIncomplete, "unfinished purge in progress; complete it before recovering records")
	}
	err := h.Update(ctx, func(tx *store.Tx) error {
		if err := saveIdentityCopy(h, tx); err != nil {
			return err
		}
		scan, opts, err := scanLedger(h, cfg)
		if err != nil {
			return err
		}
		recs, _, err := store.ReadJournalReport(h.PrivateRoot())
		if err != nil {
			return err
		}
		copies := map[string][][]byte{}
		for _, r := range recs {
			if r.EID != "" && r.EID != cfg.EntityID || r.RawB64 == "" {
				continue
			}
			if raw, dErr := base64.StdEncoding.DecodeString(r.RawB64); dErr == nil {
				copies[r.RelPath] = append(copies[r.RelPath], raw)
			}
		}
		erased := map[string]bool{}
		for _, t := range opts.Tombstones {
			for _, id := range t.Erases {
				erased[id] = true
			}
		}
		verify := func(rel string, raw []byte) bool {
			if strings.HasPrefix(rel, "laws/") {
				_, err := verifyLawEventFile(rel, raw, cfg.EntityID)
				return err == nil
			}
			e, err := ParseEntryV4(raw, opts)
			return err == nil && EntryRelPathV4(e.HK, e.ContentHex) == rel && (e.Erased || !erased[e.ID])
		}
		present := map[string]bool{}
		for _, f := range scan.healthy {
			present[f.Rel] = true
		}
		for _, d := range scan.damage {
			if !restore || !d.Serious() {
				continue
			}
			rel, raw := "", []byte(nil)
			for _, c := range slices.Backward(copies[d.RelPath]) {
				if verify(d.RelPath, c) {
					rel, raw = d.RelPath, c
					break
				}
			}
			if rel == "" && d.Plane == "entries" {
				// A renamed record still holds its own bytes.
				if own, rErr := store.ReadRegularBounded(h.Root(), d.RelPath, maxEntryBytes); rErr == nil {
					if e, pErr := parseEntryV4TolerantCRLF(own, opts); pErr == nil {
						if HasCRLF(own) {
							own = NormalizeCRLF(own)
						}
						if want := EntryRelPathV4(e.HK, e.ContentHex); !present[want] && verify(want, own) {
							rel, raw = want, own
						}
					}
				}
			}
			if rel == "" {
				rep.Unrecoverable = append(rep.Unrecoverable, d)
				continue
			}
			if err := tx.RestoreShared(rel, raw); err != nil {
				return err
			}
			rep.Restored = append(rep.Restored, rel)
			scan.healthy = append(scan.healthy, store.BulkFile{Rel: rel, Data: raw})
			present[rel] = true
		}
		var missing []store.BulkFile
		for _, f := range scan.healthy {
			if !slices.ContainsFunc(copies[f.Rel], func(c []byte) bool { return string(c) == string(f.Data) }) {
				missing = append(missing, f)
			}
		}
		if err := tx.MirrorShared(missing); err != nil {
			return err
		}
		rep.Mirrored = len(missing)
		return nil
	})
	return rep, err
}

// saveIdentityCopy keeps verified copies of FORMAT and bio.json in PrivateRoot.
// bio.json carries a random nonce, so without a copy a lost file can never be
// rebuilt and the ledger loses its identity.
func saveIdentityCopy(h *store.Home, tx *store.Tx) error {
	if _, err := LoadEntityConfig(h.Root()); err != nil {
		return err
	}
	for _, name := range []string{FormatFileName, "bio.json"} {
		raw, err := store.ReadRegularBounded(h.Root(), name, 1<<20)
		if err != nil {
			return err
		}
		rel := path.Join(identityCopyDir, name)
		if pr := h.PrivateRoot(); pr != nil {
			if old, rErr := store.ReadRegularBounded(pr, rel, 1<<20); rErr == nil && string(old) == string(raw) {
				continue
			}
		}
		if err := tx.EnsurePrivateDir(identityCopyDir); err != nil {
			return err
		}
		if err := tx.WritePrivatePlane(rel, raw, "identity-copy", false); err != nil {
			return err
		}
	}
	return nil
}

// RecoverIdentity restores a missing or unreadable FORMAT or bio.json in
// opts.LedgerDir and returns the names it wrote. It never touches a file that still
// verifies and never writes one that does not match the records on disk.
func RecoverIdentity(opts store.PrivateRootOptions) ([]string, error) {
	if opts.LedgerDir == "" {
		return nil, nil
	}
	abs, err := filepath.Abs(opts.LedgerDir)
	if err != nil {
		return nil, err
	}
	root, err := store.OpenDirPinned(abs)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	formatOK := false
	fmtRaw, fErr := store.ReadRegularBounded(root, FormatFileName, maxFormatBytes)
	if fErr == nil {
		g, pErr := ParseFormatGate(fmtRaw)
		formatOK = pErr == nil
		if formatOK && g.Read > SupportedReadVersion {
			return nil, fail(ErrFormatTooNew, "ledger needs a newer sula-bio; nothing changed")
		}
	} else if !errors.Is(fErr, os.ErrNotExist) {
		return nil, fErr
	}
	bioOK := false
	bioRaw, bErr := store.ReadRegularBounded(root, "bio.json", 1<<20)
	if bErr == nil {
		_, pErr := ParseEntityV1(bioRaw)
		bioOK = pErr == nil
	} else if !errors.Is(bErr, os.ErrNotExist) {
		return nil, bErr
	}
	if formatOK && bioOK {
		return nil, nil
	}

	owner := recordOwner(root)
	opts.LedgerDir, opts.EntityRoot = abs, abs
	if filepath.Base(abs) == ".sula-bio" {
		opts.EntityRoot = filepath.Dir(abs)
	}
	copyFmt, copyBio := findIdentityCopy(opts, owner, bioRaw, bioOK)
	var wrote []string
	write := func(name string, data []byte) error {
		if err := store.WriteFileAtomic(filepath.Join(abs, name), data, 0o600); err != nil {
			return err
		}
		wrote = append(wrote, name)
		return nil
	}
	if !bioOK {
		if copyBio == nil {
			return nil, fail(ErrEntityIdentityInvalid, "bio.json is missing or damaged and no verified private copy exists; restore it from a backup or git history")
		}
		if err := write("bio.json", copyBio); err != nil {
			return wrote, err
		}
		bioRaw = copyBio
	}
	if !formatOK {
		if copyFmt == nil {
			// Without a copy, declare version 1 only if every record proves to be
			// valid under Standard 1.0 rules.
			ent, err := ParseEntityV1(bioRaw)
			if err != nil {
				return wrote, err
			}
			if owner == "" {
				return wrote, fail(ErrFormatTooOld, "FORMAT is missing and there are no Standard 1.0 records to confirm the version; nothing changed")
			}
			if _, err := EnumerateEntriesWithOptions(root, VerifyEntryV4Options{ExpectedEID: ent.EntityID}); err != nil {
				return wrote, err
			}
			if _, damage, err := ScanLawEvents(root, ent.EntityID); err != nil || len(damage) > 0 {
				return wrote, fail(ErrFormatTooOld, "FORMAT is missing and some records do not verify under Standard 1.0; nothing changed")
			}
			copyFmt = []byte(FormatHeaderV1)
		}
		if err := write(FormatFileName, copyFmt); err != nil {
			return wrote, err
		}
	}
	return wrote, nil
}

// recordOwner returns the entity_id stated by the ledger's own records, or ""
// when there are none or they disagree.
func recordOwner(root *os.Root) string {
	owner := ""
	shards, err := root.Open("entries")
	if err != nil {
		return ""
	}
	defer shards.Close()
	dirs, _ := shards.ReadDir(-1)
	for _, d := range dirs {
		if !d.IsDir() || !shardName.MatchString(d.Name()) {
			continue
		}
		files, _ := readShard(root, path.Join("entries", d.Name()))
		for _, f := range files {
			if !IsCanonicalEntryFilename(d.Name(), f.Name()) {
				continue
			}
			raw, err := store.ReadRegularBounded(root, path.Join("entries", d.Name(), f.Name()), maxEntryBytes)
			if err != nil {
				continue
			}
			e, err := ParseEntryV4(raw, VerifyEntryV4Options{})
			if err != nil {
				continue
			}
			if owner != "" && owner != e.EntityID {
				return ""
			}
			owner = e.EntityID
		}
	}
	return owner
}

// findIdentityCopy looks through every PrivateRoot that could belong to the
// ledger. A bio.json copy counts only if it verifies and names the same entity
// as the surviving bio.json or, failing that, the records.
func findIdentityCopy(opts store.PrivateRootOptions, owner string, bioRaw []byte, bioOK bool) (format, bio []byte) {
	want := owner
	if bioOK {
		if ent, err := ParseEntityV1(bioRaw); err == nil {
			want = ent.EntityID
		}
	}
	if want == "" {
		return nil, nil
	}
	opts.EntityID = want
	for _, dir := range store.PrivateRootCandidates(opts) {
		d := filepath.Join(dir, identityCopyDir)
		pr, err := store.OpenDirPinned(d)
		if err != nil {
			continue
		}
		b, bErr := store.ReadRegularBounded(pr, "bio.json", 1<<20)
		f, fErr := store.ReadRegularBounded(pr, FormatFileName, maxFormatBytes)
		pr.Close()
		if bErr != nil {
			continue
		}
		ent, err := ParseEntityV1(b)
		if err != nil || ent.EntityID != want {
			continue
		}
		if fErr == nil {
			if _, err := ParseFormatGate(f); err == nil {
				format = f
			}
		}
		return format, b
	}
	return nil, nil
}

// DescribeRepair renders a RepairReport for people.
func DescribeRepair(rep RepairReport) string {
	var b strings.Builder
	if len(rep.Restored) > 0 {
		fmt.Fprintf(&b, "recover: repaired %d damaged record(s) from verified copies\n", len(rep.Restored))
		for _, r := range rep.Restored {
			fmt.Fprintf(&b, "  + %s\n", r)
		}
	}
	if len(rep.Unrecoverable) > 0 {
		fmt.Fprintf(&b, "recover: %d damaged record(s) have no verified copy here; restore these files from a backup or git\n", len(rep.Unrecoverable))
		for _, d := range rep.Unrecoverable {
			fmt.Fprintf(&b, "  ! %s\n", d)
		}
	}
	if rep.Mirrored > 0 {
		fmt.Fprintf(&b, "recover: added a private copy of %d record(s)\n", rep.Mirrored)
	}
	return b.String()
}

// SaveIdentityCopy stores the private copies of FORMAT and bio.json.
func SaveIdentityCopy(ctx context.Context, h *store.Home) error {
	return h.Update(ctx, func(tx *store.Tx) error { return saveIdentityCopy(h, tx) })
}
