// Package doctor checks ledger structure, repairs only what it can prove
// safe under the entity write lock, and reports three-dimensional status.
package doctor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/harness"
	"github.com/tynvik/sula-bio/internal/route"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

// Options configures one doctor run.
type Options struct {
	Path            string
	WorkspaceDir    string
	UserHome        string
	HostConfigDir   string
	HostDataDir     string
	Service         *bio.Service
	Env             harness.Env
	Fix             bool
	FixHarnesses    bool
	Provenance      bool
	AllowCacheWrite bool
	Now             func() time.Time
}

// Check is one structure item.
type Check struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // ok | error | fixed
	Summary string   `json:"summary"`
	Details []string `json:"details,omitempty"`
}

// Report is the doctor output; Healthy covers the Structure dimension only.
type Report struct {
	Healthy   bool                    `json:"healthy"`
	EntityID  string                  `json:"entity_id,omitempty"`
	Schema    string                  `json:"schema_version,omitempty"`
	FSCaps    store.FSCaps            `json:"fs_caps"`
	RoleKind  string                  `json:"role_kind,omitempty"`
	Checks    []Check                 `json:"checks"`
	Harnesses []harness.AdapterStatus `json:"harnesses,omitempty"`
	Advisory  []string                `json:"advisory,omitempty"`
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

// Run checks the five structure items. With Fix it opens the ledger for
// writing and repairs inside Home.Update after re-verifying every preimage.
func Run(ctx context.Context, o Options) Report {
	rep := Report{Healthy: true}
	add := func(c Check) {
		if c.Status == "error" {
			rep.Healthy = false
		}
		rep.Checks = append(rep.Checks, c)
	}
	h, err := store.OpenHomeWithOptions(o.Path, store.OpenHomeOptions{
		ForWrite:      false,
		UserHome:      o.UserHome,
		HostConfigDir: o.HostConfigDir,
		HostDataDir:   o.HostDataDir,
	})
	if err != nil {
		add(Check{Name: "storage", Status: "error", Summary: "ledger unavailable: " + err.Error()})
		return rep
	}
	defer func() {
		if h != nil {
			_ = h.Close()
		}
	}()
	// SPEC-1.0 §4.1: Check .sula-bio/FORMAT BEFORE opening bio.json.
	// Legacy ledgers missing FORMAT fail closed with E_FORMAT_TOO_OLD;
	// doctor --fix MUST NEVER touch or migrate legacy ledgers!
	fmtAccess, fErr := bio.CheckFormatRoot(h.Root())
	if fErr != nil {
		add(Check{Name: "format", Status: "error", Summary: fErr.Error()})
		return rep
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		add(Check{Name: "storage", Status: "error", Summary: "bio.json invalid: " + err.Error()})
		return rep
	}
	rep.EntityID, rep.Schema, rep.FSCaps, rep.RoleKind = cfg.EntityID, cfg.SchemaVersion, h.Caps(), cfg.RoleKind
	if fmtAccess.ReadOnly {
		rep.Advisory = append(rep.Advisory, fmt.Sprintf("FORMAT write=%d > supported=%d: downgraded to read-only session", fmtAccess.Gate.Write, bio.SupportedWriteVersion))
	}
	if cfg.IdentityCopied {
		rep.Advisory = append(rep.Advisory, cfg.IdentityCopiedWarning)
	}

	orphanOpts := store.PrivateRootOptions{
		EntityRoot:    h.EntityRoot(),
		LedgerDir:     h.Path(),
		EntityID:      cfg.EntityID,
		HostConfigDir: o.HostConfigDir,
		HostDataDir:   o.HostDataDir,
		UserHome:      o.UserHome,
	}
	orphaned, orphanErr := store.DetectOrphanedColocatedPrivateRoot(orphanOpts)
	var privateRootChk *Check

	legacy := false
	fix := o.Fix && !fmtAccess.ReadOnly && h.PotentiallyWritable() && !cfg.IdentityCopied
	var w *store.Home
	if fix {
		if w, err = store.OpenHomeWithOptions(o.Path, store.OpenHomeOptions{
			ForWrite:      true,
			UserHome:      o.UserHome,
			HostConfigDir: o.HostConfigDir,
			HostDataDir:   o.HostDataDir,
		}); err != nil {
			fix = false
			rep.Advisory = append(rep.Advisory, "repairs unavailable: "+err.Error())
		} else {
			defer w.Close()
			rep.FSCaps = w.Caps()
			// A dead lease would block every repair below.
			_, _ = store.CleanHomeDeadLease(w)
			if orphanErr != nil {
				privateRootChk = &Check{
					Name:    "private_root",
					Status:  "error",
					Summary: "orphaned colocated private root inspection failed: " + orphanErr.Error(),
				}
			} else if orphaned != nil {
				migRes, migErr := migrateOrphanedColocatedPrivateRoot(ctx, w, cfg.EntityID, orphaned, o.HostDataDir, o.UserHome)
				if migErr != nil {
					privateRootChk = &Check{
						Name:    "private_root",
						Status:  "error",
						Summary: "orphaned colocated private root migration failed: " + migErr.Error(),
						Details: []string{
							fmt.Sprintf("colocated: %s", orphaned.ColocatedPath),
							fmt.Sprintf("target: %s", orphaned.TargetPath),
						},
					}
				} else {
					privateRootChk = &Check{
						Name:    "private_root",
						Status:  "fixed",
						Summary: migRes.Summary(),
						Details: migRes.Details(),
					}
					bio.ResetRuntimeCaches()
					_ = h.Close()
					h = nil
					if reopened, rErr := store.OpenHomeWithOptions(o.Path, store.OpenHomeOptions{
						ForWrite:      false,
						UserHome:      o.UserHome,
						HostConfigDir: o.HostConfigDir,
						HostDataDir:   o.HostDataDir,
					}); rErr == nil {
						h = reopened
						if refreshedCfg, cErr := bio.OpenConfig(h); cErr == nil {
							cfg = refreshedCfg
						}
					} else {
						add(Check{Name: "storage", Status: "error", Summary: "ledger reopen after private_root migration failed: " + rErr.Error()})
						return rep
					}
				}
			}
			svc := o.Service
			if svc == nil {
				svc = &bio.Service{}
			}
			if n, pErr := svc.ProtectRecords(ctx, w, cfg); pErr != nil {
				rep.Advisory = append(rep.Advisory, "private record copies unavailable: "+pErr.Error())
			} else if n > 0 {
				rep.Advisory = append(rep.Advisory, fmt.Sprintf("added a private copy of %d record(s), so sula-bio recover can repair them if a file is damaged", n))
			}
		}
	}
	if privateRootChk == nil {
		if orphanErr != nil {
			privateRootChk = &Check{
				Name:    "private_root",
				Status:  "error",
				Summary: "orphaned colocated private root inspection failed: " + orphanErr.Error(),
			}
		} else if orphaned != nil {
			details := []string{
				fmt.Sprintf("orphaned colocated data at %s (%s)", orphaned.ColocatedPath, strings.Join(orphaned.SubstantiveItems, ", ")),
				fmt.Sprintf("active git-common-dir private root: %s", orphaned.TargetPath),
				"run `sula-bio doctor --fix` to losslessly migrate colocated private data and host trust approvals",
			}
			if orphaned.HasColocatedTrust {
				details = append(details, "note: colocated private/trust.json is never trusted or promoted; only host-controlled $SULA_BIO_DATA/trust/<eid>.json approvals are migrated")
			}
			privateRootChk = &Check{
				Name:    "private_root",
				Status:  "error",
				Summary: fmt.Sprintf("orphaned colocated %s detected after git init (%s); run sula-bio doctor --fix", filepath.Join(filepath.Base(h.Path()), "private"), strings.Join(orphaned.SubstantiveItems, ", ")),
				Details: details,
			}
		}
	}
	for _, diag := range cfg.TrustDiagnostics {
		rep.Advisory = append(rep.Advisory, diag)
	}
	add(storeCheck(h, cfg, legacy))
	if privateRootChk != nil {
		add(*privateRootChk)
	}
	permChk, parasites, conflicts := permissions(ctx, h, w, cfg, legacy, fix, &rep.Advisory)
	add(permChk)
	add(controllersCheck(cfg))
	pubkeys := cfg.ControllerPubKeys()
	tombstones, tErr := bio.LoadErasuresForEntity(h.Root(), h.PrivateRoot(), cfg.EntityID, cfg.ActiveControllers(), pubkeys)
	if tErr != nil {
		add(Check{Name: "erasures", Status: "error", Summary: "erasure tombstone verification failed", Details: []string{tErr.Error()}})
	}
	entries, entriesChk := entriesCheck(h, cfg, tombstones, &rep.Advisory)
	add(entriesChk)
	lawsLedger, lawsChk := lawsCheckWithLedger(ctx, o, h, w, cfg, legacy, fix, &rep.Advisory)
	add(lawsChk)
	add(proposalsCheck(h, cfg))
	add(sessionsCheck(ctx, o, h, w, cfg, entries, lawsLedger.Head, tombstones, legacy, fix))
	if hygChk := hygieneCheck(ctx, h, w, cfg, legacy, fix, parasites, conflicts, &rep.Advisory); hygChk != nil {
		add(*hygChk)
	}
	if jChk := journalCheck(h, cfg, o.Provenance, &rep.Advisory); jChk != nil {
		add(*jChk)
	}
	add(peersCheck(cfg, o.UserHome))
	if wlChk := workspaceLinkCheck(o); wlChk != nil {
		add(*wlChk)
	}
	if o.Env.HomeDir != "" {
		rep.Harnesses = harnessStatus(o.Env, o.FixHarnesses || fix, &rep.Advisory)
	}
	return rep
}

func storeCheck(h *store.Home, cfg bio.ConfigV3, legacy bool) Check {
	caps := h.Caps()
	c := Check{Name: "storage", Status: "ok", Summary: fmt.Sprintf("schema %s, %s, role %s, %s", cfg.SchemaVersion, cfg.EntityKind, cfg.RoleKind, caps.Summary())}
	if legacy {
		c.Details = append(c.Details, "legacy ledger is read-only; run sula-bio migrate --from <old> --to <new> --apply")
	}
	if caps.ReadOnly {
		c.Details = append(c.Details, "filesystem "+caps.FSType+" is read-only; attach via local_proxy if writes are needed")
	}
	if warn := caps.PermWarning(cfg.Mode); warn != "" {
		c.Details = append(c.Details, warn+": personal mode operating without POSIX permissions on "+caps.FSType)
	}
	if _, nested := h.Root().Lstat(".git"); nested == nil && h.EntityRoot() != h.Path() {
		if _, outer := safeexec.FindParentGitRoot(h.EntityRoot()); outer {
			c.Details = append(c.Details, "the ledger has its own nested .git, so the surrounding repository does not track its records")
		}
	}
	st, err := h.Root().Stat(".")
	if err != nil || !st.IsDir() {
		return Check{Name: c.Name, Status: "error", Summary: "ledger root is not a directory"}
	}
	return c
}

type permTarget struct {
	rel   string
	dir   bool
	local bool
	truth bool
}

func collectTargets(root *os.Root) (targets []permTarget, parasites []string, conflicts []string, err error) {
	targets = []permTarget{{rel: ".", dir: true, truth: true}}
	for _, f := range []string{"FORMAT", "bio.json", ".gitignore", ".gitattributes", ".ignore"} {
		if _, err := root.Lstat(f); err == nil {
			targets = append(targets, permTarget{rel: f, truth: true})
		}
	}
	// Scan top-level ledger root for OS parasites or sync conflicts (e.g. ._bio.json).
	if topF, oErr := root.Open("."); oErr == nil {
		topNames, _ := topF.ReadDir(-1)
		_ = topF.Close()
		for _, n := range topNames {
			switch store.ClassifyEntryName(n.Name()) {
			case store.EntryOSParasite, store.EntryTempResidue:
				parasites = append(parasites, n.Name())
			case store.EntrySyncConflict:
				conflicts = append(conflicts, n.Name())
			}
		}
	}
	var walk func(rel string, depth int, isTruth, isLocal bool) error
	walk = func(rel string, depth int, isTruth, isLocal bool) error {
		st, err := root.Lstat(rel)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link", rel)
		}
		corrupt := strings.Contains(rel, ".corrupt-")
		if !st.IsDir() {
			targets = append(targets, permTarget{rel: rel, local: isLocal || corrupt, truth: isTruth && !corrupt})
			return nil
		}
		targets = append(targets, permTarget{rel: rel, dir: true, local: isLocal, truth: isTruth})
		if depth == 0 {
			return nil
		}
		f, err := root.Open(rel)
		if err != nil {
			return err
		}
		names, err := f.ReadDir(-1)
		f.Close()
		if err != nil {
			return err
		}
		for _, n := range names {
			childRel := path.Join(rel, n.Name())
			switch store.ClassifyEntryName(n.Name()) {
			case store.EntryTempResidue, store.EntryOSParasite:
				parasites = append(parasites, childRel)
				continue
			case store.EntrySyncConflict:
				conflicts = append(conflicts, childRel)
				continue
			}
			if err := walk(childRel, depth-1, isTruth, isLocal); err != nil {
				return err
			}
		}
		return nil
	}
	for _, dir := range []string{"entries", "laws", "erasures", "controllers", "signals", "proposals"} {
		if err := walk(dir, 3, true, false); err != nil {
			return nil, nil, nil, err
		}
	}
	for _, dir := range []string{"locks", "views", "sessions"} {
		if err := walk(dir, 3, false, false); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := walk("local", 2, false, true); err != nil {
		return nil, nil, nil, err
	}
	if err := walk("private", 4, false, true); err != nil {
		return nil, nil, nil, err
	}
	slices.Sort(parasites)
	slices.Sort(conflicts)
	return targets, parasites, conflicts, nil
}

func wantFor(t permTarget, perms store.Perms, gid int) (os.FileMode, int) {
	if t.local {
		if t.dir {
			return 0o700, -1
		}
		return 0o600, -1
	}
	if t.dir {
		return perms.Dir, gid
	}
	return perms.File, gid
}

func coreGitignoreLines(_ bio.ConfigV3) []string {
	return []string{"private/", "local/", "locks/", "views/", "sessions/", "probe-cache.json", "*.tmp", "*.corrupt-*"}
}

func collectTopLevelTargets(root *os.Root) ([]permTarget, error) {
	targets := []permTarget{{rel: ".", dir: true, truth: true}}
	for _, f := range []string{"FORMAT", "bio.json", ".gitignore", ".gitattributes", ".ignore"} {
		st, err := root.Lstat(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symbolic link", f)
		}
		targets = append(targets, permTarget{rel: f, truth: true})
	}
	topDirs := []struct {
		rel   string
		truth bool
		local bool
	}{
		{"entries", true, false},
		{"laws", true, false},
		{"erasures", true, false},
		{"controllers", true, false},
		{"signals", true, false},
		{"proposals", true, false},
		{"locks", false, false},
		{"views", false, false},
		{"sessions", false, false},
		{"local", false, true},
		{"private", false, true},
	}
	for _, d := range topDirs {
		st, err := root.Lstat(d.rel)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symbolic link", d.rel)
		}
		targets = append(targets, permTarget{rel: d.rel, dir: st.IsDir(), truth: d.truth, local: d.local})
	}
	for _, lf := range []string{"locks/write.lock", "locks/write.lease"} {
		st, err := root.Lstat(lf)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symbolic link", lf)
		}
		targets = append(targets, permTarget{rel: lf})
	}
	return targets, nil
}

func permissionsFast(h *store.Home, cfg bio.ConfigV3, legacy bool) Check {
	c := Check{Name: "permissions", Status: "ok"}
	perms := store.PermsForMode(cfg.Mode)
	gid := h.GID()
	caps := h.Caps()
	targets, err := collectTopLevelTargets(h.Root())
	if err != nil {
		return Check{Name: c.Name, Status: "error", Summary: err.Error()}
	}
	projectTruth := cfg.LocalAttachment && cfg.Mode == store.ModePersonal
	var bad []permTarget
	for _, t := range targets {
		st, err := h.Root().Lstat(t.rel)
		if err != nil {
			c.Details = append(c.Details, t.rel+": "+err.Error())
			continue
		}
		if projectTruth && t.truth && !t.local {
			if err := store.VerifyProjectTruthPermissionsForCaps(st, caps); err != nil {
				bad = append(bad, t)
				c.Details = append(c.Details, t.rel+": "+err.Error())
			}
			continue
		}
		want, g := wantFor(t, perms, gid)
		if err := store.VerifyPermissionsForCaps(st, want, g, caps); err != nil {
			bad = append(bad, t)
			c.Details = append(c.Details, t.rel+": "+err.Error())
		}
	}
	var missingCore []string
	if !legacy {
		raw, err := store.ReadRegularBounded(h.Root(), ".gitignore", 1<<20)
		rawLines := strings.Split(string(raw), "\n")
		lines := make([]string, len(rawLines))
		for i, l := range rawLines {
			lines[i] = strings.TrimRight(l, "\r")
		}
		for _, want := range coreGitignoreLines(cfg) {
			if err != nil || !slices.Contains(lines, want) {
				missingCore = append(missingCore, want)
			}
		}
		if len(missingCore) > 0 {
			c.Details = append(c.Details, ".gitignore missing managed lines: "+strings.Join(missingCore, " "))
		}
	}
	if len(bad) == 0 && len(missingCore) == 0 {
		if caps.PermClass == store.PermAuthoritativeNonPOSIX || (caps.PermClass == store.PermDynamicVFS && caps.Probed && !caps.POSIXPerms) {
			c.Summary = fmt.Sprintf("top-level paths (%d anchors) checked (%s: non-POSIX mode/uid delegated to mount; deep audit: sula-bio doctor)", len(targets), caps.FSType)
		} else {
			c.Summary = fmt.Sprintf("top-level paths (%d anchors) match %s mode (deep audit: sula-bio doctor)", len(targets), cfg.Mode)
		}
		return c
	}
	c.Status = "error"
	c.Summary = fmt.Sprintf("%d top-level permission or ignore drift item(s) (deep audit: sula-bio doctor)", len(bad)+len(missingCore))
	return c
}

func permissions(ctx context.Context, h, w *store.Home, cfg bio.ConfigV3, legacy, fix bool, advisory *[]string) (Check, []string, []string) {
	c := Check{Name: "permissions", Status: "ok"}
	perms := store.PermsForMode(cfg.Mode)
	gid := h.GID()
	caps := h.Caps()
	targets, parasites, conflicts, err := collectTargets(h.Root())
	if err != nil {
		return Check{Name: c.Name, Status: "error", Summary: err.Error()}, parasites, conflicts
	}
	if caps.PermClass == store.PermDynamicVFS && !caps.Probed {
		*advisory = append(*advisory, fmt.Sprintf("dynamic VFS (%s) unprobed: mode bits enforced after first write", caps.FSType))
	}
	projectTruth := cfg.LocalAttachment && cfg.Mode == store.ModePersonal
	var bad []permTarget
	for _, t := range targets {
		st, err := h.Root().Lstat(t.rel)
		if err != nil {
			c.Details = append(c.Details, t.rel+": "+err.Error())
			continue
		}
		if projectTruth && t.truth && !t.local {
			if err := store.VerifyProjectTruthPermissionsForCaps(st, caps); err != nil {
				bad = append(bad, t)
				c.Details = append(c.Details, t.rel+": "+err.Error())
			}
			continue
		}
		want, g := wantFor(t, perms, gid)
		if err := store.VerifyPermissionsForCaps(st, want, g, caps); err != nil {
			bad = append(bad, t)
			c.Details = append(c.Details, t.rel+": "+err.Error())
		}
	}
	var missingCore []string
	var missingOptional []string
	if !legacy {
		raw, err := store.ReadRegularBounded(h.Root(), ".gitignore", 1<<20)
		rawLines := strings.Split(string(raw), "\n")
		lines := make([]string, len(rawLines))
		for i, l := range rawLines {
			lines[i] = strings.TrimRight(l, "\r")
		}
		coreSet := coreGitignoreLines(cfg)
		for _, want := range coreSet {
			if err != nil || !slices.Contains(lines, want) {
				missingCore = append(missingCore, want)
			}
		}
		for _, want := range strings.Split(strings.TrimSpace(bio.ManagedGitignoreFor(cfg)), "\n") {
			if strings.HasPrefix(want, "#") || slices.Contains(coreSet, want) {
				continue
			}
			if err != nil || !slices.Contains(lines, want) {
				missingOptional = append(missingOptional, want)
			}
		}
		if len(missingCore) > 0 {
			c.Details = append(c.Details, ".gitignore missing managed lines: "+strings.Join(missingCore, " "))
		}
	}
	if len(bad) == 0 && len(missingCore) == 0 {
		if caps.PermClass == store.PermAuthoritativeNonPOSIX || (caps.PermClass == store.PermDynamicVFS && caps.Probed && !caps.POSIXPerms) {
			c.Summary = fmt.Sprintf("%d paths checked (%s: non-POSIX mode/uid delegated to mount)", len(targets), caps.FSType)
		} else {
			c.Summary = fmt.Sprintf("%d paths match %s mode", len(targets), cfg.Mode)
		}
		return c, parasites, conflicts
	}
	if !fix {
		c.Status, c.Summary = "error", fmt.Sprintf("%d permission or ignore drift item(s)", len(bad)+len(missingCore))
		return c, parasites, conflicts
	}
	if w.Caps().POSIXPerms {
		// Tighten drifted lock directory/file permissions first so w.Update can safely
		// acquire the write lock; Lstat rejects symlinks before chmod.
		for _, t := range bad {
			if t.rel != "locks" && t.rel != "locks/write.lock" && t.rel != "locks/write.lease" &&
				t.rel != "private" && t.rel != "private/locks" && t.rel != "private/locks/write.lock" && t.rel != "private/locks/write.lease" {
				continue
			}
			st, statErr := w.Root().Lstat(t.rel)
			if statErr != nil || st.Mode()&os.ModeSymlink != 0 {
				c.Status, c.Summary = "error", "repair failed: lock path invalid"
				return c, parasites, conflicts
			}
			want, g := wantFor(t, perms, gid)
			if g >= 0 {
				if err := w.Root().Lchown(t.rel, -1, g); err != nil {
					c.Status, c.Summary = "error", "repair failed: "+err.Error()
					return c, parasites, conflicts
				}
			}
			if err := w.Root().Chmod(t.rel, want); err != nil {
				c.Status, c.Summary = "error", "repair failed: "+err.Error()
				return c, parasites, conflicts
			}
		}
	}
	missingAll := append(slices.Clone(missingCore), missingOptional...)
	err = w.Update(ctx, func(tx *store.Tx) error {
		if w.Caps().POSIXPerms {
			for _, t := range bad {
				want, g := wantFor(t, perms, gid)
				if g >= 0 {
					if err := w.Root().Lchown(t.rel, -1, g); err != nil {
						return err
					}
				}
				if err := w.Root().Chmod(t.rel, want); err != nil {
					return err
				}
				st, err := w.Root().Lstat(t.rel)
				if err != nil {
					return err
				}
				if err := store.VerifyPermissions(st, want, g); err != nil {
					return err
				}
			}
		}
		if len(missingAll) > 0 {
			raw, _ := store.ReadRegularBounded(w.Root(), ".gitignore", 1<<20)
			text := string(bio.NormalizeCRLF(raw))
			if text != "" && !strings.HasSuffix(text, "\n") {
				text += "\n"
			}
			if text == "" {
				text = strings.SplitN(bio.ManagedGitignore, "\n", 2)[0] + "\n"
			}
			text += strings.Join(missingAll, "\n") + "\n"
			return tx.Replace(".gitignore", []byte(text), "doctor-gitignore")
		}
		return nil
	})
	if err != nil {
		c.Status, c.Summary = "error", "repair failed: "+err.Error()
		return c, parasites, conflicts
	}
	c.Status, c.Summary = "fixed", fmt.Sprintf("repaired %d permission and %d ignore item(s)", len(bad), len(missingCore))
	return c, parasites, conflicts
}

func hygieneCheck(ctx context.Context, h, w *store.Home, cfg bio.ConfigV3, legacy, fix bool, parasites, conflicts []string, advisory *[]string) *Check {
	if legacy {
		return nil
	}
	crlfHits := bio.ScanCRLFTruthFiles(h.Root(), cfg)
	_, hasLease, deadLease, _ := store.InspectHomeLease(h)

	// Check .gitattributes (advisory on legacy v0.3 ledgers so existing 55+ ledgers stay 0 problems).
	missingGitAttr := false
	if rawAttr, err := store.ReadRegularBounded(h.Root(), ".gitattributes", 64<<10); err != nil {
		missingGitAttr = true
	} else {
		found := false
		for line := range strings.SplitSeq(string(bio.NormalizeCRLF(rawAttr)), "\n") {
			if strings.TrimSpace(line) == "* -text" {
				found = true
				break
			}
		}
		missingGitAttr = !found
	}

	removableParasites := make([]string, 0, len(parasites))
	for _, p := range parasites {
		if store.IsSafeRemovableParasite(h.Root(), p) {
			removableParasites = append(removableParasites, p)
		}
	}

	if len(crlfHits) == 0 && len(conflicts) == 0 && !(hasLease && deadLease) {
		if missingGitAttr {
			if fix && w != nil {
				_ = w.Update(ctx, func(tx *store.Tx) error {
					return tx.Replace(".gitattributes", []byte(bio.ManagedGitattributes), "doctor-gitattributes")
				})
			} else {
				*advisory = append(*advisory, "recommended: run doctor --fix to install .gitattributes (* -text) against Git core.autocrlf")
			}
		}
		if len(removableParasites) > 0 {
			if fix && w != nil {
				cleaned := 0
				for _, p := range removableParasites {
					if store.IsSafeRemovableParasite(w.Root(), p) && w.Root().Remove(p) == nil {
						cleaned++
					}
				}
				if cleaned > 0 {
					return &Check{Name: "hygiene", Status: "fixed", Summary: fmt.Sprintf("cleaned %d OS/temp parasite file(s)", cleaned)}
				}
			} else {
				*advisory = append(*advisory, fmt.Sprintf("%d OS/temp parasite file(s) ignored (run doctor --fix to clean)", len(removableParasites)))
			}
		}
		return nil
	}

	c := Check{Name: "hygiene", Status: "error"}
	var reasons []string
	var fixableCRLF []bio.CRLFHit
	unverifiedCRLF := 0
	for _, hit := range crlfHits {
		if hit.Verified {
			fixableCRLF = append(fixableCRLF, hit)
			c.Details = append(c.Details, fmt.Sprintf("crlf_line_endings (hash-verified recoverable): %s", hit.RelPath))
		} else {
			unverifiedCRLF++
			c.Details = append(c.Details, fmt.Sprintf("crlf_line_endings (unverified/corrupt, manual review required): %s", hit.RelPath))
		}
	}
	if len(crlfHits) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d CRLF truth file(s)", len(crlfHits)))
	}
	for _, cf := range conflicts {
		c.Details = append(c.Details, "sync_conflict (never auto-deleted; review and merge manually): "+cf)
	}
	if len(conflicts) > 0 {
		reasons = append(reasons, fmt.Sprintf("%d sync conflict file(s)", len(conflicts)))
	}
	if hasLease && deadLease {
		reasons = append(reasons, "1 dead orphan write.lease")
		c.Details = append(c.Details, "locks/write.lease belongs to a dead or expired holder (doctor --fix cleans safely)")
	}

	if !fix || w == nil {
		c.Summary = strings.Join(reasons, ", ")
		return &c
	}

	fixedParts := []string{}
	if hasLease && deadLease {
		if cleaned, err := store.CleanHomeDeadLease(w); err == nil && cleaned {
			fixedParts = append(fixedParts, "cleaned dead write.lease")
			deadLease = false
		}
	}
	if len(fixableCRLF) > 0 || missingGitAttr {
		err := w.Update(ctx, func(tx *store.Tx) error {
			for _, hit := range fixableCRLF {
				// Re-read inside lock and ensure raw bytes unchanged before rewriting canonical LF.
				again, err := store.ReadRegularBounded(w.Root(), hit.RelPath, bio.MaxSessionFileBytes+1)
				if err != nil || string(again) != string(hit.RawBytes) {
					return fmt.Errorf("%s changed before CRLF repair", hit.RelPath)
				}
				if err := tx.Replace(hit.RelPath, hit.LFBytes, "doctor-crlf-lf"); err != nil {
					return err
				}
			}
			if missingGitAttr {
				if err := tx.Replace(".gitattributes", []byte(bio.ManagedGitattributes), "doctor-gitattributes"); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			c.Summary = "hygiene repair failed: " + err.Error()
			return &c
		}
		if len(fixableCRLF) > 0 {
			fixedParts = append(fixedParts, fmt.Sprintf("restored canonical LF on %d file(s)", len(fixableCRLF)))
		}
		if missingGitAttr {
			fixedParts = append(fixedParts, "installed .gitattributes")
		}
	}
	if len(removableParasites) > 0 {
		cleaned := 0
		for _, p := range removableParasites {
			if store.IsSafeRemovableParasite(w.Root(), p) && w.Root().Remove(p) == nil {
				cleaned++
			}
		}
		if cleaned > 0 {
			fixedParts = append(fixedParts, fmt.Sprintf("cleaned %d parasite(s)", cleaned))
		}
	}
	if len(conflicts) > 0 || unverifiedCRLF > 0 || deadLease {
		c.Status = "error"
		c.Summary = fmt.Sprintf("remaining hygiene issues (%d conflict(s), %d unverified CRLF)", len(conflicts), unverifiedCRLF)
		return &c
	}
	c.Status = "fixed"
	c.Summary = strings.Join(fixedParts, "; ")
	return &c
}

func controllersCheck(cfg bio.ConfigV3) Check {
	c := Check{Name: "controllers", Status: "ok"}
	if cfg.GovernanceUnapprovedBoot {
		c.Summary = "0 active controllers (unapproved post-genesis bootstrap ignored)"
		if cfg.GovernanceErr != nil {
			c.Details = append(c.Details, cfg.GovernanceErr.Error())
		}
		return c
	}
	if cfg.GovernanceErr != nil {
		c.Status = "error"
		c.Summary = "controller governance DAG invalid"
		c.Details = []string{cfg.GovernanceErr.Error()}
		return c
	}
	if cfg.Governance == nil || !cfg.Governance.Enabled {
		c.Summary = "0 active controllers (personal mode)"
		return c
	}
	st := cfg.Governance
	c.Summary = fmt.Sprintf("%d active controller(s) (threshold %d, source %s, %d event(s), %d revoked, %d endorsed)",
		len(st.ActiveKeys), st.Threshold, st.Source, st.EventCount, len(st.Revoked), len(st.Endorsements))
	for _, w := range st.Warnings {
		c.Details = append(c.Details, w)
	}
	return c
}

func entriesCheck(h *store.Home, cfg bio.ConfigV3, tombstones []bio.ErasureV1, advisory *[]string) ([]bio.EntryV3, Check) {
	c := Check{Name: "entries", Status: "ok"}
	if tombstones == nil {
		tombstones = []bio.ErasureV1{}
	}
	entries, damage, err := bio.EnumerateEntriesReport(h.Root(), bio.VerifyEntryV4Options{
		ExpectedEID:  cfg.EntityID,
		Tombstones:   tombstones,
		Controllers:  cfg.ActiveControllers(),
		PubKeys:      cfg.ControllerPubKeys(),
		Revoked:      cfg.ControllerRevoked(),
		Endorsements: cfg.ControllerEndorsements(),
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, Check{Name: c.Name, Status: "error", Summary: "entries/ is missing"}
	}
	if err != nil {
		return nil, Check{Name: c.Name, Status: "error", Summary: "entry validation failed", Details: []string{err.Error()}}
	}
	serious := 0
	for _, d := range damage {
		c.Details = append(c.Details, d.String())
		if d.Serious() {
			serious++
		}
	}
	if serious > 0 {
		c.Status = "error"
		c.Summary = fmt.Sprintf("entry validation failed: %d damaged file(s), %d healthy; run sula-bio recover", serious, len(entries))
		return entries, c
	}
	fold := bio.FoldEntriesV4(entries)
	erasedCount := 0
	invisCount := 0
	for _, e := range entries {
		if e.Erased {
			erasedCount++
		}
		if len(e.InvisibleTags) > 0 {
			invisCount++
			if advisory != nil {
				*advisory = append(*advisory, fmt.Sprintf("%s: entry %s contains raw invisible Unicode", bio.WarnInvisibleUnicode, e.ID))
			}
		}
	}
	for _, w := range fold.Warnings {
		if advisory != nil {
			*advisory = append(*advisory, w+": one or more entry references are absent from this checkout")
		}
	}
	c.Summary = fmt.Sprintf("%d entries (%d active, %d erased, %d contested), ledger_head %s",
		len(entries), len(fold.Active), erasedCount, len(fold.Contested), bio.LedgerHead(entries)[:16])
	if invisCount > 0 {
		c.Details = append(c.Details, fmt.Sprintf("%s: %d entry file(s) contain unescaped invisible Unicode", bio.WarnInvisibleUnicode, invisCount))
	}
	return entries, c
}

func lawsCheck(ctx context.Context, o Options, h, w *store.Home, cfg bio.ConfigV3, legacy, fix bool, advisory *[]string) Check {
	_, c := lawsCheckWithLedger(ctx, o, h, w, cfg, legacy, fix, advisory)
	return c
}

func lawsCheckWithLedger(ctx context.Context, o Options, h, w *store.Home, cfg bio.ConfigV3, legacy, fix bool, advisory *[]string) (bio.LawLedger, Check) {
	c := Check{Name: "laws", Status: "ok"}
	if legacy {
		return bio.LawLedger{}, Check{Name: c.Name, Status: "error", Summary: bio.ErrFormatTooOld + ": pre-1.0 legacy laws are unsupported"}
	}
	ledger, err := bio.ReadLawLedger(h, cfg)
	if err != nil {
		lc := Check{Name: c.Name, Status: "error", Summary: err.Error()}
		if _, damage, sErr := bio.ScanLawEvents(h.Root(), cfg.EntityID); sErr == nil && len(damage) > 0 {
			lc.Summary = fmt.Sprintf("%d damaged law event file(s); run sula-bio recover", len(damage))
			for _, d := range damage {
				lc.Details = append(lc.Details, d.String())
			}
		}
		return bio.LawLedger{}, lc
	}
	for _, warn := range ledger.Warnings {
		if advisory != nil {
			*advisory = append(*advisory, warn+": law event references an absent parent event")
		}
	}
	if len(ledger.InvisibleHits) > 0 && advisory != nil {
		*advisory = append(*advisory, fmt.Sprintf("%s: %d law event(s) contain unescaped invisible Unicode", bio.WarnInvisibleUnicode, len(ledger.InvisibleHits)))
	}
	contested := 0
	for _, st := range ledger.Laws {
		if st.Status == "contested" {
			contested++
		}
	}
	if fix && w != nil {
		text, _ := bio.RenderLawsV4(ledger, nil, 0)
		_ = w.WriteDerivedFile("views/laws.md", []byte(text))
	}
	headShort := ledger.Head
	if len(headShort) > 17 {
		headShort = headShort[:17]
	}
	c.Summary = fmt.Sprintf("%d laws (%d contested, %d proposals), %d events, head %s",
		len(ledger.Rules), contested, len(ledger.Proposals), len(ledger.Events), headShort)
	return ledger, c
}

func proposalsCheck(h *store.Home, cfg bio.ConfigV3) Check {
	_, c := proposalsCheckWithList(h, cfg)
	return c
}

func proposalsCheckWithList(h *store.Home, cfg bio.ConfigV3) ([]bio.ProposalStatus, Check) {
	list, err := bio.EnumerateProposals(h.Root(), cfg)
	if err != nil {
		return nil, Check{Name: "proposals", Status: "error", Summary: err.Error()}
	}
	pending := 0
	for _, p := range list {
		if p.Status == "pending" {
			pending++
		}
	}
	return list, Check{Name: "proposals", Status: "ok", Summary: fmt.Sprintf("%d proposals, %d pending", len(list), pending)}
}

func sessionsCheck(ctx context.Context, o Options, h, w *store.Home, cfg bio.ConfigV3, entries []bio.EntryV3, lawsHead string, tombstones []bio.ErasureV1, legacy, fix bool) Check {
	c := Check{Name: "sessions", Status: "ok"}
	if tombstones == nil {
		tombstones = []bio.ErasureV1{}
	}
	records, err := bio.EnumerateSessionFilesWithOptions(h.SessionsRoot(), cfg, bio.VerifySessionV2Options{
		Tombstones:  tombstones,
		Controllers: cfg.ActiveControllers(),
		PubKeys:     cfg.ControllerPubKeys(),
	})
	if err != nil {
		return Check{Name: c.Name, Status: "error", Summary: err.Error()}
	}
	sessionTurns := map[string]int{}
	totalTurns := 0
	fixedCount := 0
	errCount := 0
	for _, rec := range records {
		if rec.Err == nil {
			sessionTurns[rec.SessionID] = len(rec.Parsed.Turns)
			totalTurns += len(rec.Parsed.Turns)
			continue
		}
		if rec.Parsed.RecoverableTail && fix && !legacy && w != nil {
			repairErr := w.Update(ctx, func(tx *store.Tx) error {
				again, err := store.ReadRegularBounded(w.SessionsRoot(), rec.RelPath, bio.MaxSessionFileBytes+1)
				if err != nil || string(again) != string(rec.Raw) {
					return errors.New("session file changed before repair; no change made")
				}
				qLabel := rec.SessionID
				if len(qLabel) > 48 {
					sum := sha256.Sum256([]byte(rec.SessionID))
					qLabel = rec.SessionID[:24] + "-" + hex.EncodeToString(sum[:6])
				}
				qName := fmt.Sprintf("locks/sessions-%s.jsonl.corrupt-%d", qLabel, o.now().UnixNano())
				if err := tx.PublishPrivate(qName, rec.Raw, "doctor-session-quarantine"); err != nil {
					return err
				}
				return tx.WritePrivatePlane(rec.RelPath, rec.Raw[:rec.Parsed.ValidPrefix], "doctor-session-truncate", false)
			})
			if repairErr != nil {
				errCount++
				c.Details = append(c.Details, fmt.Sprintf("%s: repair failed: %v", rec.RelPath, repairErr))
				continue
			}
			reparsed, pErr := bio.ParseSessionFile(rec.Raw[:rec.Parsed.ValidPrefix], cfg.EntityID, rec.SessionID)
			if pErr != nil {
				errCount++
				c.Details = append(c.Details, fmt.Sprintf("%s: post-repair validation failed: %v", rec.RelPath, pErr))
				continue
			}
			fixedCount++
			sessionTurns[rec.SessionID] = len(reparsed.Turns)
			totalTurns += len(reparsed.Turns)
			c.Details = append(c.Details, fmt.Sprintf("%s: quarantined torn tail; kept %d valid bytes (%d turns)", rec.RelPath, rec.Parsed.ValidPrefix, len(reparsed.Turns)))
			continue
		}
		errCount++
		detailMsg := fmt.Sprintf("%s: %v", rec.RelPath, rec.Err)
		if rec.Parsed.RecoverableTail {
			detailMsg += " (torn tail can be quarantined with doctor --fix)"
		} else {
			detailMsg += " (not a recoverable tail; manual review required)"
		}
		c.Details = append(c.Details, detailMsg)
	}
	if fix && !legacy && w != nil {
		svc := o.Service
		if svc == nil {
			svc = &bio.Service{}
		}
		ledgerHead := bio.LedgerHead(entries)
		sessDigest := bio.SessionsDigest(records)
		idxMeta := bio.InspectWorldIndex(w, cfg, ledgerHead, lawsHead, sessDigest)
		if fixedCount > 0 || !idxMeta.Present || idxMeta.Stale {
			if _, rbErr := svc.RebuildWorldIndexFromTruth(w, cfg); rbErr != nil {
				errCount++
				c.Details = append(c.Details, fmt.Sprintf("world index rebuild failed: %v", rbErr))
			} else if fixedCount == 0 {
				fixedCount++
				c.Details = append(c.Details, "rebuilt stale/missing world index from verified truth")
			}
		}
	}
	brokenRefs := 0
	for _, e := range entries {
		for _, ref := range e.EvidenceRefs {
			if !strings.HasPrefix(ref, "session:") {
				continue
			}
			sr, ok := bio.ParseSessionRef(ref)
			if !ok {
				brokenRefs++
				c.Details = append(c.Details, fmt.Sprintf("broken session ref %s -> %s (invalid format)", e.ID, ref))
				continue
			}
			maxTurn, exists := sessionTurns[sr.SessionID]
			if !exists {
				brokenRefs++
				c.Details = append(c.Details, fmt.Sprintf("broken session ref %s -> %s (session missing)", e.ID, ref))
				continue
			}
			if sr.StartTurn > 0 && sr.EndTurn > maxTurn {
				brokenRefs++
				c.Details = append(c.Details, fmt.Sprintf("broken session ref %s -> %s (turn out of range 1..%d)", e.ID, ref, maxTurn))
			}
		}
	}
	if errCount > 0 || brokenRefs > 0 {
		c.Status = "error"
		c.Summary = fmt.Sprintf("%d corrupt session file(s), %d broken session ref(s)", errCount, brokenRefs)
		return c
	}
	if fixedCount > 0 {
		c.Status = "fixed"
		c.Summary = fmt.Sprintf("quarantined %d torn session tail(s); %d sessions, %d turns", fixedCount, len(records), totalTurns)
		return c
	}
	c.Summary = fmt.Sprintf("%d sessions, %d turns", len(records), totalTurns)
	return c
}

func peersCheck(cfg bio.ConfigV3, userHome string) Check {
	c := Check{Name: "peers", Status: "ok"}
	if err := bio.ValidatePeers(cfg.EntityID, cfg.Peers); err != nil {
		return Check{Name: c.Name, Status: "error", Summary: "invalid peers configuration: " + err.Error()}
	}
	if len(cfg.Peers) == 0 && len(cfg.UnapprovedPeers) == 0 {
		c.Summary = "0 peers configured"
		return c
	}
	active, grantOnly, errCount := 0, 0, 0
	for _, p := range cfg.UnapprovedPeers {
		errCount++
		label := p.Alias
		if label == "" {
			label = p.EntityID[:min(len(p.EntityID), 12)]
		}
		c.Details = append(c.Details, fmt.Sprintf("peer %s (%s): unapproved — E_TRUST_UNAPPROVED: not approved in trust.json", label, p.EntityID[:min(len(p.EntityID), 12)]))
	}
	for _, p := range cfg.Peers {
		insp := bio.InspectPeer(cfg, p, userHome)
		label := p.Alias
		if label == "" {
			label = p.EntityID[:min(len(p.EntityID), 12)]
		}
		switch insp.Status {
		case "active:readonly", "active:readwrite":
			active++
		case "grant-only":
			grantOnly++
		default:
			errCount++
			msg := fmt.Sprintf("peer %s (%s): %s", label, p.EntityID[:min(len(p.EntityID), 12)], insp.Status)
			if insp.Error != "" {
				msg += " — " + insp.Error
			}
			c.Details = append(c.Details, msg)
		}
	}
	total := len(cfg.Peers) + len(cfg.UnapprovedPeers)
	if errCount > 0 {
		c.Status = "error"
		c.Summary = fmt.Sprintf("%d peer(s): %d active, %d grant-only, %d problem(s)", total, active, grantOnly, errCount)
		return c
	}
	c.Summary = fmt.Sprintf("%d peer(s) verified (%d active, %d grant-only)", total, active, grantOnly)
	return c
}

func workspaceLinkCheck(o Options) *Check {
	if strings.TrimSpace(o.WorkspaceDir) == "" {
		return nil
	}
	userHome := o.UserHome
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	linkDir, linkPath, found := route.FindWorkspaceLink(o.WorkspaceDir, userHome)
	if !found {
		return nil
	}
	link, targetCfg, err := route.VerifyWorkspaceLink(linkDir, userHome)
	if err != nil {
		return &Check{
			Name:    "workspace_link",
			Status:  "error",
			Summary: fmt.Sprintf("%s invalid: %v", linkPath, err),
		}
	}
	return &Check{
		Name:    "workspace_link",
		Status:  "ok",
		Summary: fmt.Sprintf("%s -> %s (%s, 0600)", linkPath, link.Home, targetCfg.EntityID[:12]),
	}
}

func harnessStatus(env harness.Env, fix bool, advisory *[]string) []harness.AdapterStatus {
	var out []harness.AdapterStatus
	for _, a := range harness.BuiltinAdapters() {
		st := a.Status(env)
		if fix && st.Detected && (st.State == "missing" || st.State == "drifted") {
			if _, err := a.Attach(env, false); err != nil {
				*advisory = append(*advisory, a.Name()+": "+err.Error())
			}
			st = a.Status(env)
		}
		if st.Detected && st.State != "attached" {
			msg := fmt.Sprintf("harness %s is %s", a.Name(), st.State)
			if len(st.Issues) > 0 {
				msg += " (" + strings.Join(st.Issues, "; ") + ")"
			}
			*advisory = append(*advisory, msg)
		}
		out = append(out, st)
	}
	return out
}

// Status is the three-dimensional report. Only Structure affects exit codes.
type Status struct {
	EntityID    string         `json:"entity_id"`
	Writable    bool           `json:"writable"`
	Hidden      bool           `json:"hidden,omitempty"`
	Structure   StructureState `json:"structure"`
	Maintenance Maintenance    `json:"maintenance"`
	Persistence Persistence    `json:"persistence"`
}

type StructureState struct {
	Status string  `json:"status"`
	Checks []Check `json:"checks"`
}

type Maintenance struct {
	EntryCount           int      `json:"entry_count"`
	ObservationEntries   int      `json:"observation_entries"`
	SessionCount         int      `json:"session_count"`
	SessionTurnCount     int      `json:"session_turn_count"`
	GroundedEntriesCount int      `json:"grounded_entries_count"`
	PendingProposals     int      `json:"pending_proposals"`
	StaleProposals30d  int      `json:"stale_proposals_30d"`
	UncataloguedTopics         []string `json:"uncatalogued_topics"`
	UnsortedEntries            int      `json:"unsorted_entries"`
	ActiveUnsortedEntries      int      `json:"active_unsorted_entries"`
	SupersededUnsortedEntries  int      `json:"superseded_unsorted_entries"`
	ActiveStateWithoutSubject  int      `json:"active_state_without_subject"`
	ActiveEventsWithoutSubject int      `json:"active_events_without_subject"`
	SubjectConflicts           []string `json:"subject_conflicts"`
	ContestedSubjects          []string `json:"contested_subjects"`
	ContestedEntries           int      `json:"contested_entries"`
	DanglingSourceRefs         int      `json:"dangling_source_refs"`
	LawsCitingErased           int      `json:"laws_citing_erased,omitempty"`
	LawsCitingContested        int      `json:"laws_citing_contested,omitempty"`
	LawsWithoutSources         int      `json:"laws_without_sources"`
	LawsCitingReplaced int      `json:"laws_citing_superseded"`
	LawsUnverified180d int      `json:"laws_unverified_180d"`
	UnspecifiedRatio   float64  `json:"unspecified_ratio"`
	ClockRegress       bool     `json:"clock_regress"`
	IncompleteGroups   []string `json:"incomplete_groups"`
	OpenArchaeology    []string `json:"open_archaeology_cursors"`
	FieldFlapping      []string `json:"field_flapping"`
	TempResidue        int                 `json:"temp_residue"`
	LegacyReadOnly     bool                `json:"legacy_read_only"`
	LegacyLawsPending  bool                `json:"legacy_laws_pending,omitempty"`
	Index              *bio.WorldIndexMeta `json:"index,omitempty"`
	Warnings           []string            `json:"warnings,omitempty"`
}

type Persistence struct {
	GitInitialized           bool     `json:"git_initialized"`
	GitManagedBy             string   `json:"git_managed_by,omitempty"`
	Uncommitted              int      `json:"uncommitted_truth_files"`
	Untracked                int      `json:"untracked_truth_files"`
	GitHeadExcludesUntracked bool     `json:"git_head_excludes_untracked"`
	Unpushed                 int      `json:"unpushed"`
	HasUpstream              bool     `json:"has_upstream"`
	LedgerHead               string   `json:"ledger_head"`
	LawsHead                 string   `json:"laws_head"`
	GovDigest                string   `json:"gov_digest,omitempty"`
	CorruptEvidence          []string `json:"corrupt_evidence"`
}

// BuildStatus runs a fast, epistemically honest status pass (top-level anchor
// permissions + incremental cached entry/session summaries + scoped git status)
// while leaving full tree permission walks and per-turn SHA-256 chain audits to
// doctor.Run. When o.AllowCacheWrite is false, zero disk writes occur.
func BuildStatus(ctx context.Context, o Options) (Status, error) {
	o.Fix, o.FixHarnesses, o.Env = false, false, harness.Env{}
	st := Status{Structure: StructureState{Status: "ok"}}
	m := &st.Maintenance
	m.UncataloguedTopics, m.ContestedSubjects, m.SubjectConflicts, m.IncompleteGroups, m.OpenArchaeology, m.FieldFlapping = []string{}, []string{}, []string{}, []string{}, []string{}, []string{}
	st.Persistence.GitHeadExcludesUntracked = true
	st.Persistence.CorruptEvidence = []string{}

	addCheck := func(c Check) {
		if c.Status == "error" {
			st.Structure.Status = "error"
		}
		st.Structure.Checks = append(st.Structure.Checks, c)
	}

	h, err := store.OpenHomeWithOptions(o.Path, store.OpenHomeOptions{
		ForWrite:      false,
		UserHome:      o.UserHome,
		HostConfigDir: o.HostConfigDir,
		HostDataDir:   o.HostDataDir,
	})
	if err != nil {
		addCheck(Check{Name: "storage", Status: "error", Summary: "ledger unavailable: " + err.Error()})
		return st, err
	}
	defer h.Close()

	fmtAccess, fErr := bio.CheckFormatRoot(h.Root())
	if fErr != nil {
		addCheck(Check{Name: "format", Status: "error", Summary: fErr.Error()})
		return st, nil
	}
	cfg, err := bio.OpenConfig(h)
	if err != nil {
		addCheck(Check{Name: "storage", Status: "error", Summary: "bio.json invalid: " + err.Error()})
		return st, nil
	}
	st.EntityID = cfg.EntityID
	st.Writable = fmtAccess.CanWrite() && cfg.RoleKind != "backup_readonly" && h.PotentiallyWritable()
	st.Hidden = cfg.Hidden
	legacy := false
	m.LegacyReadOnly = fmtAccess.ReadOnly
	now := o.now()
	allowCache := o.AllowCacheWrite && !fmtAccess.ReadOnly && h.CachePath() != "" && h.PotentiallyWritable() && cfg.RoleKind != "backup_readonly"
	if allowCache {
		if w, wErr := store.OpenHomeWithOptions(o.Path, store.OpenHomeOptions{
			ForWrite:      true,
			UserHome:      o.UserHome,
			HostConfigDir: o.HostConfigDir,
			HostDataDir:   o.HostDataDir,
		}); wErr == nil {
			svc := o.Service
			if svc == nil {
				svc = &bio.Service{}
			}
			if _, rbErr := svc.RebuildWorldIndex(w, cfg); rbErr != nil {
				addCheck(Check{Name: "index_refresh", Status: "warn", Summary: "derived index rebuild failed: " + rbErr.Error()})
			}
			w.Close()
		} else {
			addCheck(Check{Name: "index_refresh", Status: "warn", Summary: "unable to open writable ledger for index refresh: " + wErr.Error()})
		}
		allowCache = false
	}

	storageChk := storeCheck(h, cfg, legacy)
	permChk := permissionsFast(h, cfg, legacy)

	var (
		wg       sync.WaitGroup
		gitInfo  store.GitInfo
		sessSum  bio.SessionFastSummary
		sessErr  error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		gitInfo = store.InspectGitLedgerFast(h.Path(), cfg.LocalAttachment, cfg.Policy.TrustedGit)
	}()
	go func() {
		defer wg.Done()
		sessSum, sessErr = bio.SummarizeSessionsFast(h, cfg, now, allowCache)
	}()

	entriesSum, entriesErr := bio.SummarizeEntriesFast(h, cfg, now, allowCache)
	lawsLedger, lawsChk := lawsCheckWithLedger(ctx, o, h, nil, cfg, legacy, false, &m.Warnings)
	propList, propChk := proposalsCheckWithList(h, cfg)
	peersChk := peersCheck(cfg, o.UserHome)
	wlChk := workspaceLinkCheck(o)

	wg.Wait()

	addCheck(storageChk)
	if orphaned, oErr := store.DetectOrphanedColocatedPrivateRoot(store.PrivateRootOptions{
		EntityRoot:    h.EntityRoot(),
		LedgerDir:     h.Path(),
		EntityID:      cfg.EntityID,
		HostConfigDir: o.HostConfigDir,
		HostDataDir:   o.HostDataDir,
		UserHome:      o.UserHome,
	}); oErr == nil && orphaned != nil {
		msg := fmt.Sprintf("orphaned colocated %s after git init (%s); run sula-bio doctor --fix", filepath.Join(filepath.Base(h.Path()), "private"), strings.Join(orphaned.SubstantiveItems, ", "))
		addCheck(Check{Name: "private_root", Status: "warn", Summary: msg})
		m.Warnings = append(m.Warnings, "private_root: "+msg)
	}
	addCheck(permChk)

	// Entries check (honest indexed fast check).
	if errors.Is(entriesErr, os.ErrNotExist) {
		addCheck(Check{Name: "entries", Status: "error", Summary: "entries/ is missing"})
		m.Warnings = append(m.Warnings, "entries: "+entriesErr.Error())
	} else if entriesErr != nil {
		addCheck(Check{Name: "entries", Status: "error", Summary: "entry validation failed", Details: []string{entriesErr.Error()}})
		m.Warnings = append(m.Warnings, "entries: "+entriesErr.Error())
	} else {
		entChk := Check{
			Name:    "entries",
			Status:  "ok",
			Summary: fmt.Sprintf("%d entries, ledger_head %s (SBEC01; deep verify: doctor)", len(entriesSum.Entries), entriesSum.LedgerHead[:16]),
		}
		addCheck(entChk)
		st.Persistence.LedgerHead = entriesSum.LedgerHead
		maintenanceFromMeta(cfg, entriesSum.Entries, lawsLedger, lawsChk.Status != "error", m, &st.Persistence, now)
	}

	addCheck(lawsChk)
	addCheck(propChk)

	// Sessions check (honest catalog fast check).
	if sessErr != nil {
		addCheck(Check{Name: "sessions", Status: "error", Summary: sessErr.Error()})
		m.Warnings = append(m.Warnings, "sessions: "+sessErr.Error())
	} else {
		m.SessionCount = sessSum.SessionCount
		m.SessionTurnCount = sessSum.TurnCount
		addCheck(Check{
			Name:    "sessions",
			Status:  "ok",
			Summary: fmt.Sprintf("%d sessions, %d turns (catalog; deep hash verify: doctor)", sessSum.SessionCount, sessSum.TurnCount),
		})
	}

	addCheck(peersChk)
	if wlChk != nil {
		addCheck(*wlChk)
	}

	idxMeta := bio.InspectWorldIndex(h, cfg, st.Persistence.LedgerHead, st.Persistence.LawsHead, sessSum.SessionsDigest)
	m.Index = &idxMeta
	if gd, gErr := bio.GovDigestStrict(h, cfg); gErr == nil {
		st.Persistence.GovDigest = gd
	}

	for _, p := range propList {
		if p.Status != "pending" && p.Status != "stale" {
			continue
		}
		m.PendingProposals++
		if t, err := time.Parse(time.RFC3339Nano, p.RecordedAt); err == nil && now.Sub(t) > 30*24*time.Hour {
			m.StaleProposals30d++
		}
	}

	cacheReport(h, m, now)
	m.TempResidue = entriesSum.TempResidue + sessSum.TempResidue + countTempDirs(h.Root(), "locks", "proposals")
	if _, err := h.Root().Lstat("locks/laws.pending.json"); err == nil && m.LegacyReadOnly {
		m.LegacyLawsPending = true
	}
	st.Persistence.CorruptEvidence = corruptEvidenceHome(h)
	st.Persistence.GitInitialized, st.Persistence.GitManagedBy, st.Persistence.Unpushed, st.Persistence.HasUpstream = gitInfo.Initialized, gitInfo.ManagedBy, gitInfo.Unpushed, gitInfo.HasUpstream
	for _, line := range gitInfo.DirtyFiles {
		if strings.HasPrefix(line, "??") {
			st.Persistence.Untracked++
		} else {
			st.Persistence.Uncommitted++
		}
	}
	return st, nil
}

func maintenanceFromMeta(cfg bio.ConfigV3, entries []bio.EntryMeta, laws bio.LawLedger, lawsOK bool, m *Maintenance, p *Persistence, now time.Time) {
	fold := bio.FoldEntriesMeta(entries)
	m.ContestedEntries = len(fold.ContestedSet)
	superseded := fold.SupersededSet
	resolved := map[string]bool{}
	allIDs := make(map[string]bool, len(entries))
	erasedIDs := make(map[string]bool)
	for _, e := range entries {
		allIDs[e.ID] = true
		if e.Erased {
			erasedIDs[e.ID] = true
		}
		for _, id := range e.Resolves {
			resolved[id] = true
		}
	}
	unknown := map[string]bool{}
	activeBySubject := map[string]map[string]bool{}
	unspecified := 0
	maxRecorded := ""
	var latestObs *bio.EntryMeta
	var latestObsTime time.Time
	for i := range entries {
		e := &entries[i]
		m.EntryCount++
		if e.RecordedAt > maxRecorded {
			maxRecorded = e.RecordedAt
		}
		if e.SourceType == "observed" && e.Kind == "observation" {
			et, _ := time.Parse(time.RFC3339Nano, e.RecordedAt)
			if latestObs == nil || et.After(latestObsTime) || (et.Equal(latestObsTime) && e.ID > latestObs.ID) {
				latestObs = e
				latestObsTime = et
			}
		}
		if e.Kind == "observation" {
			m.ObservationEntries++
			continue
		}
		isSup := superseded[e.ID]
		if !isSup && !e.Erased && e.HasEvidence {
			m.GroundedEntriesCount++
		}
		if !isSup && !e.Erased && e.EffectiveTemporalLaw() == "state" {
			if e.SubjectKey != "" {
				if activeBySubject[e.SubjectKey] == nil {
					activeBySubject[e.SubjectKey] = map[string]bool{}
				}
				// Key by ID+Seal so same-HK multi-seal contested variants are preserved (T2).
				activeBySubject[e.SubjectKey][e.ID+"#"+e.RecordSHA256] = true
			} else if e.Kind == "event" {
				m.ActiveEventsWithoutSubject++
			} else {
				m.ActiveStateWithoutSubject++
			}
		}
		switch {
		case e.Topic == "unsorted":
			m.UnsortedEntries++
			if isSup {
				m.SupersededUnsortedEntries++
			} else if !e.Erased {
				m.ActiveUnsortedEntries++
			}
		case !slices.Contains(cfg.Topics, e.Topic) && !slices.Contains([]string{"observations", "signal"}, e.Topic):
			unknown[e.Topic] = true
		}
		if e.SourceType == "unspecified" {
			unspecified++
		}
		for _, other := range e.ConflictsWith {
			if !resolved[e.ID] && !resolved[other] && !superseded[e.ID] && !superseded[other] {
				m.ContestedSubjects = append(m.ContestedSubjects, e.ID+"<>"+other)
			}
		}
	}
	for subj, variants := range activeBySubject {
		if len(variants) >= 2 {
			m.SubjectConflicts = append(m.SubjectConflicts, subj)
		}
	}
	slices.Sort(m.SubjectConflicts)
	for t := range unknown {
		m.UncataloguedTopics = append(m.UncataloguedTopics, t)
	}
	slices.Sort(m.UncataloguedTopics)
	slices.Sort(m.ContestedSubjects)
	if n := m.EntryCount - m.ObservationEntries; n > 0 {
		m.UnspecifiedRatio = float64(unspecified) / float64(n)
	}
	if t, err := time.Parse(time.RFC3339Nano, maxRecorded); err == nil && t.After(now.Add(time.Minute)) {
		m.ClockRegress = true
	}
	if lawsOK || laws.Head != "" {
		p.LawsHead = laws.Head
		for _, r := range laws.Rules {
			if len(r.SourceRefs) == 0 {
				m.LawsWithoutSources++
			}
			citedSuperseded := false
			citedErased := false
			citedContested := false
			for _, ref := range r.SourceRefs {
				if id, ok := strings.CutPrefix(ref, "entry:"); ok {
					if !allIDs[id] {
						m.DanglingSourceRefs++
					} else {
						if erasedIDs[id] && !citedErased {
							m.LawsCitingErased++
							citedErased = true
						}
						if fold.ContestedSet[id] && !citedContested {
							m.LawsCitingContested++
							citedContested = true
						}
						if superseded[id] && !citedSuperseded {
							m.LawsCitingReplaced++
							citedSuperseded = true
						}
					}
				}
			}
			stamp := r.UpdatedAt
			if t, err := time.Parse(time.RFC3339Nano, stamp); err != nil || now.Sub(t) > 180*24*time.Hour {
				m.LawsUnverified180d++
			}
		}
	}
	if latestObs != nil && len(latestObs.IncompleteGroups) > 0 {
		for g, why := range latestObs.IncompleteGroups {
			m.IncompleteGroups = append(m.IncompleteGroups, g+":"+why)
		}
		slices.Sort(m.IncompleteGroups)
	}
}

func cacheReport(h *store.Home, m *Maintenance, now time.Time) {
	if h.CachePath() == "" {
		return
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return
	}
	defer root.Close()
	if raw, err := store.ReadRegularBounded(root, "cursors.json", 1<<20); err == nil {
		var cursors map[string]struct {
			Completed bool `json:"completed"`
		}
		if json.Unmarshal(raw, &cursors) == nil {
			for name, c := range cursors {
				if !c.Completed {
					m.OpenArchaeology = append(m.OpenArchaeology, name)
				}
			}
			slices.Sort(m.OpenArchaeology)
		}
	}
	if raw, err := store.ReadRegularBounded(root, "debounce.json", 1<<20); err == nil {
		var state map[string]struct {
			Suppressed time.Time `json:"suppressed_until"`
		}
		if json.Unmarshal(raw, &state) == nil {
			for key, f := range state {
				if f.Suppressed.After(now) {
					m.FieldFlapping = append(m.FieldFlapping, key)
				}
			}
			slices.Sort(m.FieldFlapping)
		}
	}
	if raw, err := store.ReadRegularBounded(root, "clock_regress", 128); err == nil {
		if _, pErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw))); pErr == nil {
			m.ClockRegress = true
		}
	}
}

func countTempDirs(root *os.Root, dirs ...string) int {
	n := 0
	var scan func(rel string, depth int)
	scan = func(rel string, depth int) {
		f, err := root.Open(rel)
		if err != nil {
			return
		}
		names, err := f.ReadDir(-1)
		f.Close()
		if err != nil {
			return
		}
		for _, e := range names {
			if strings.HasPrefix(e.Name(), ".tmp-") {
				n++
			} else if e.IsDir() && depth > 0 {
				scan(path.Join(rel, e.Name()), depth-1)
			}
		}
	}
	for _, d := range dirs {
		scan(d, 2)
	}
	return n
}

func corruptEvidenceHome(h *store.Home) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range []*os.Root{h.PrivateRoot(), h.Root()} {
		if r == nil {
			continue
		}
		for _, item := range corruptEvidence(r) {
			if !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
	}
	slices.Sort(out)
	return out
}

func journalCheck(h *store.Home, cfg bio.ConfigV3, checkProvenance bool, advisory *[]string) *Check {
	if _, skipped, err := store.ReadJournalReport(h.PrivateRoot()); err == nil && len(skipped) > 0 {
		*advisory = append(*advisory, fmt.Sprintf("%d unreadable journal line(s) skipped: %s", len(skipped), strings.Join(skipped[:min(len(skipped), 3)], "; ")))
	}
	unpub, uErr := store.FindUnpublishedJournal(h.Root(), h.PrivateRoot(), cfg.EntityID, store.ScopeForHome(h))
	pending, pErr := store.FindPendingJournal(h.PrivateRoot(), cfg.EntityID)
	var provFindings []store.ProvenanceFinding
	var provErr error
	if checkProvenance {
		hostname, _ := os.Hostname()
		provFindings, provErr = store.CheckProvenance(h.Root(), h.PrivateRoot(), cfg.EntityID, h.PrivateMode(), store.ResolveHostID(), hostname)
	}
	if uErr != nil || pErr != nil || provErr != nil {
		var errs []string
		if uErr != nil {
			errs = append(errs, uErr.Error())
		}
		if pErr != nil {
			errs = append(errs, pErr.Error())
		}
		if provErr != nil {
			errs = append(errs, provErr.Error())
		}
		return &Check{Name: "journal", Status: "error", Summary: "journal inspection failed", Details: errs}
	}
	if len(unpub) == 0 && len(pending) == 0 && len(provFindings) == 0 {
		if !checkProvenance {
			return nil
		}
		return &Check{Name: "journal", Status: "ok", Summary: fmt.Sprintf("private=%s, 0 unpublished, 0 pending, 0 provenance warnings", h.PrivateMode())}
	}
	c := Check{Name: "journal", Status: "ok"}
	var parts []string
	if len(unpub) > 0 {
		parts = append(parts, fmt.Sprintf("%s: %d unpublished committed record(s)", store.WarnJournalUnpublished, len(unpub)))
		for _, r := range unpub {
			c.Details = append(c.Details, fmt.Sprintf("%s: %s (run sula-bio recover to restore)", store.WarnJournalUnpublished, r.RelPath))
		}
		*advisory = append(*advisory, fmt.Sprintf("%s: %d committed journal record(s) absent from working tree (run sula-bio recover)", store.WarnJournalUnpublished, len(unpub)))
	}
	if len(pending) > 0 {
		parts = append(parts, fmt.Sprintf("%d pending detached-HEAD record(s)", len(pending)))
		for _, r := range pending {
			c.Details = append(c.Details, fmt.Sprintf("pending: %s (run sula-bio journal apply once back on a branch)", r.RelPath))
		}
		*advisory = append(*advisory, fmt.Sprintf("%d pending journal record(s) waiting for branch checkout (run sula-bio journal apply)", len(pending)))
	}
	if len(provFindings) > 0 {
		parts = append(parts, fmt.Sprintf("%s: %d record(s)", store.WarnForgedOrForeign, len(provFindings)))
		for _, f := range provFindings {
			c.Details = append(c.Details, fmt.Sprintf("%s: %s (%s)", f.Code, f.RelPath, f.Reason))
		}
		*advisory = append(*advisory, fmt.Sprintf("%s: %d shared-plane record(s) absent from local PrivateRoot/journal/", store.WarnForgedOrForeign, len(provFindings)))
	}
	c.Summary = strings.Join(parts, "; ")
	return &c
}

func corruptEvidence(root *os.Root) []string {
	out := []string{}
	f, err := root.Open("locks")
	if err != nil {
		return out
	}
	defer f.Close()
	names, _ := f.ReadDir(-1)
	for _, n := range names {
		if strings.Contains(n.Name(), ".corrupt-") {
			out = append(out, "locks/"+n.Name())
		}
	}
	slices.Sort(out)
	return out
}
