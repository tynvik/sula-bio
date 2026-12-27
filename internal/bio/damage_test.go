package bio

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tynvik/sula-bio/internal/store"
)

type damageLab struct {
	t   *testing.T
	svc *Service
	h   *store.Home
	cfg Config
}

func newDamageLab(t *testing.T, n int) *damageLab {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".sula-bio")
	svc := &Service{}
	cfg, err := svc.InitializeV3(context.Background(), dir, ConfigV3{EntityKind: "project", AttachedTo: Attachment{Type: "proxy"}, Policy: DefaultPolicy()}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(dir, true, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	l := &damageLab{t: t, svc: svc, h: h, cfg: cfg}
	for i := range n {
		l.tell(RecordInput{Kind: "fact", Title: "fact", Body: "body " + string(rune('a'+i)), IdempotencyKey: "damage-" + string(rune('a'+i))})
	}
	return l
}

func (l *damageLab) tell(in RecordInput) string {
	l.t.Helper()
	in.Topic, in.SourceType = "architecture", "told:human"
	r, err := l.svc.Record(context.Background(), l.h, l.cfg.EntityID, in)
	if err != nil {
		l.t.Fatal(err)
	}
	return r.ID
}

func (l *damageLab) file(id string) string {
	l.t.Helper()
	m, _ := filepath.Glob(filepath.Join(l.h.Path(), "entries", "*", id+".*.md"))
	if len(m) != 1 {
		l.t.Fatalf("expected one file for %s, got %v", id, m)
	}
	return m[0]
}

func (l *damageLab) entries() []EntryV4 {
	l.t.Helper()
	got, err := LoadEntriesCataloged(l.h, l.cfg, true)
	if err != nil {
		l.t.Fatalf("one damaged file must not fail the read: %v", err)
	}
	return got
}

func (l *damageLab) repair() RepairReport {
	l.t.Helper()
	rep, err := l.svc.RepairDamage(context.Background(), l.h, l.cfg)
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

func flipByte(t *testing.T, file, at string) []byte {
	t.Helper()
	orig, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(orig)
	i := bytes.LastIndex(bad, []byte(at))
	if i < 0 {
		t.Fatalf("%q not in %s", at, file)
	}
	bad[i] ^= 1
	if err := os.WriteFile(file, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	return orig
}

func TestDamagedEntryIsIsolatedAndRestored(t *testing.T) {
	l := newDamageLab(t, 3)
	old := l.tell(RecordInput{Kind: "fact", Title: "old", Body: "old value", IdempotencyKey: "damage-old"})
	fix := l.tell(RecordInput{Kind: "correction", Title: "new", Body: "new value", Supersedes: old, IdempotencyKey: "damage-new"})
	file := l.file(fix)
	orig := flipByte(t, file, "new value")

	for range 2 { // the second read must not be hidden by a cache
		if got := l.entries(); len(got) != 4 {
			t.Fatalf("expected the 4 healthy entries, got %d", len(got))
		}
		d := SeriousDamage(l.h.Path())
		if len(d) != 1 || d[0].ID != fix || len(d[0].Affects) != 1 || d[0].Affects[0] != old {
			t.Fatalf("damage must name the file and the record it replaced: %+v", d)
		}
	}
	if _, err := EnumerateEntries(l.h.Root(), l.cfg); ErrorPayload(err).Code != ErrCorruptEntry || ErrorPayload(err).Detail["rel_path"] == nil {
		t.Fatalf("strict reads must still fail and name the file, got %v", err)
	}

	rep := l.repair()
	if len(rep.Restored) != 1 || len(rep.Unrecoverable) != 0 {
		t.Fatalf("repair: %+v", rep)
	}
	if got, _ := os.ReadFile(file); !bytes.Equal(got, orig) {
		t.Fatal("restored file is not byte-identical")
	}
	if got := l.entries(); len(got) != 5 || len(SeriousDamage(l.h.Path())) != 0 {
		t.Fatalf("after repair: %d entries, damage %v", len(got), SeriousDamage(l.h.Path()))
	}
}

func TestRepairWithoutCopyLeavesFileAlone(t *testing.T) {
	l := newDamageLab(t, 2)
	id := l.entries()[0].ID
	flipByte(t, l.file(id), "body")
	bad, _ := os.ReadFile(l.file(id))
	if err := os.RemoveAll(filepath.Join(l.h.PrivatePath(), "journal")); err != nil {
		t.Fatal(err)
	}
	if rep := l.repair(); len(rep.Unrecoverable) != 1 || len(rep.Restored) != 0 || rep.Mirrored != 1 {
		t.Fatalf("repair: %+v", rep)
	}
	if got, _ := os.ReadFile(l.file(id)); !bytes.Equal(got, bad) {
		t.Fatal("an unrecoverable file must be left as found")
	}
	if rep := l.repair(); rep.Mirrored != 0 {
		t.Fatalf("mirroring must be idempotent, added %d more", rep.Mirrored)
	}
}

func TestStrayAndRenamedEntryFiles(t *testing.T) {
	l := newDamageLab(t, 3)
	id := l.entries()[0].ID
	file := l.file(id)
	raw, _ := os.ReadFile(file)
	dup := strings.TrimSuffix(file, ".md") + " 2.md"
	for _, p := range []string{dup, filepath.Join(filepath.Dir(file), "notes.md"), filepath.Join(l.h.Path(), "entries", "README.md")} {
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := l.entries(); len(got) != 3 || len(SeriousDamage(l.h.Path())) != 0 {
		t.Fatalf("extra files must be ignored: %d entries, %v", len(got), SeriousDamage(l.h.Path()))
	}
	// Only the renamed file is left: the record is missing and must be reported.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(l.h.PrivatePath(), "journal")); err != nil {
		t.Fatal(err)
	}
	if got := l.entries(); len(got) != 2 || len(SeriousDamage(l.h.Path())) != 1 {
		t.Fatalf("renamed record must be reported: %d entries, %v", len(got), SeriousDamage(l.h.Path()))
	}
	if rep := l.repair(); len(rep.Restored) != 1 {
		t.Fatalf("repair: %+v", rep)
	}
	if got, _ := os.ReadFile(file); !bytes.Equal(got, raw) {
		t.Fatal("renamed record was not put back under its canonical name")
	}
}

func TestRepairNeverRevivesPurgedEntry(t *testing.T) {
	l := newDamageLab(t, 2)
	l.repair()
	id := l.entries()[0].ID
	file := l.file(id)
	secret, _ := os.ReadFile(file)
	if _, err := l.svc.Purge(context.Background(), l.h, l.cfg.EntityID, PurgeInput{EntryIDs: []string{id}, ReasonClass: "user_request", By: "tester"}); err != nil {
		t.Fatal(err)
	}
	// Put the plaintext back as a renamed copy and break the erased file.
	if err := os.WriteFile(strings.TrimSuffix(file, ".md")+" 2.md", secret, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.repair()
	if got, _ := os.ReadFile(file); bytes.Equal(got, secret) || bytes.Contains(got, []byte("body ")) {
		t.Fatal("repair brought purged content back")
	}
}

func TestUnsupportedCritStaysFatal(t *testing.T) {
	if isolatableErr(fail(ErrUnsupportedCrit, "x")) || isolatableErr(context.Canceled) || isolatableErr(os.ErrNotExist) {
		t.Fatal("only damaged files may be isolated")
	}
}

func TestDamagedLawIsIsolatedForReadsOnly(t *testing.T) {
	l := newDamageLab(t, 0)
	head := EmptyLawsHead
	for _, txt := range []string{"law one", "law two"} {
		r, err := l.svc.ApplyLaw(context.Background(), l.h, l.cfg.EntityID, LawOp{Action: "add", Scope: "core", Text: txt, Why: "test", ExpectHead: head, OpID: strings.ReplaceAll(txt, " ", "-")})
		if err != nil {
			t.Fatal(err)
		}
		head = r.Head
	}
	files, _ := filepath.Glob(filepath.Join(l.h.Path(), "laws", "events", "*", "*.json"))
	orig := flipByte(t, files[0], "law ")
	ledger, err := ReadLawsTolerant(l.h, l.cfg)
	if err != nil || len(ledger.Laws) != 1 || len(SeriousDamage(l.h.Path())) != 1 {
		t.Fatalf("reads must keep the healthy law: laws=%d damage=%v err=%v", len(ledger.Laws), SeriousDamage(l.h.Path()), err)
	}
	if _, err := l.svc.ApplyLaw(context.Background(), l.h, l.cfg.EntityID, LawOp{Action: "add", Scope: "core", Text: "law three", Why: "test", ExpectHead: ledger.Head, OpID: "law-three"}); ErrorPayload(err).Code != ErrLawsCorrupt {
		t.Fatalf("law writes must refuse a damaged DAG, got %v", err)
	}
	if rep := l.repair(); len(rep.Restored) != 1 {
		t.Fatalf("repair: %+v", rep)
	}
	if got, _ := os.ReadFile(files[0]); !bytes.Equal(got, orig) {
		t.Fatal("restored law is not byte-identical")
	}
}

func TestRecoverIdentity(t *testing.T) {
	l := newDamageLab(t, 2)
	dir := l.h.Path()
	opts := store.PrivateRootOptions{LedgerDir: dir}
	bio, _ := os.ReadFile(filepath.Join(dir, "bio.json"))
	for _, tc := range []struct {
		name  string
		harm  func()
		wrote int
	}{
		{"healthy", func() {}, 0},
		{"FORMAT missing", func() { os.Remove(filepath.Join(dir, "FORMAT")) }, 1},
		{"bio.json missing", func() { os.Remove(filepath.Join(dir, "bio.json")) }, 1},
		{"both damaged", func() {
			os.WriteFile(filepath.Join(dir, "FORMAT"), []byte("junk"), 0o600)
			os.WriteFile(filepath.Join(dir, "bio.json"), []byte("{}"), 0o600)
		}, 2},
		{"FORMAT missing, no copy", func() {
			os.Remove(filepath.Join(dir, "FORMAT"))
			os.RemoveAll(filepath.Join(l.h.PrivatePath(), identityCopyDir))
		}, 1},
	} {
		tc.harm()
		wrote, err := RecoverIdentity(opts)
		if err != nil || len(wrote) != tc.wrote {
			t.Fatalf("%s: wrote %v err %v", tc.name, wrote, err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "bio.json")); !bytes.Equal(got, bio) {
			t.Fatalf("%s: bio.json changed", tc.name)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "FORMAT")); string(got) != FormatHeaderV1 {
			t.Fatalf("%s: FORMAT is %q", tc.name, got)
		}
	}
	os.Remove(filepath.Join(dir, "bio.json"))
	if _, err := RecoverIdentity(opts); ErrorPayload(err).Code != ErrEntityIdentityInvalid {
		t.Fatalf("without a copy bio.json must not be invented, got %v", err)
	}
	// A ledger that states a newer format is never rewritten.
	os.WriteFile(filepath.Join(dir, "bio.json"), bio, 0o600)
	os.WriteFile(filepath.Join(dir, "FORMAT"), []byte("sula-bio/format read=2 write=2\n"), 0o600)
	os.Remove(filepath.Join(dir, "bio.json"))
	if _, err := RecoverIdentity(opts); ErrorPayload(err).Code != ErrFormatTooNew {
		t.Fatalf("newer FORMAT must stay untouched, got %v", err)
	}
}

func TestSessionShowReadsPastDamage(t *testing.T) {
	l := newDamageLab(t, 0)
	for _, txt := range []string{"zebra one", "zebra two", "zebra three", "zebra four"} {
		if _, err := l.svc.SessionAppend(context.Background(), l.h, l.cfg.EntityID, SessionAppendInput{SessionID: "sess-damage", Role: "user", Content: txt, IdempotencyKey: strings.ReplaceAll(txt, " ", "-")}); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(l.h.PrivatePath(), "sessions", "*", "sess-damage.jsonl"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	orig, _ := os.ReadFile(files[0])
	lines := strings.Split(string(orig), "\n")
	for name, broken := range map[string]string{
		"content": strings.Replace(lines[1], "zebra two", "zebra 2wo", 1),
		"line":    "{garbage",
		"empty":   "",
	} {
		cp := append([]string(nil), lines...)
		cp[1] = broken
		if err := os.WriteFile(files[0], []byte(strings.Join(cp, "\n")), 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := l.svc.SessionShow(l.h, l.cfg, SessionShowOptions{SessionID: "sess-damage"})
		if err != nil || res.TotalTurns != 4 || len(res.Damage) != 1 || res.Damage[0].TurnSeq != 2 {
			t.Fatalf("%s: turns=%d damage=%+v err=%v", name, res.TotalTurns, res.Damage, err)
		}
		if !res.Turns[1].Damaged || strings.Contains(res.Turns[1].Content, "2wo") || res.Turns[3].Content != "zebra four" {
			t.Fatalf("%s: %+v", name, res.Turns)
		}
		if name == "content" && res.Turns[1].Role != "user" {
			t.Fatalf("a verified envelope should survive content damage: %+v", res.Turns[1])
		}
		if len(SeriousDamage(l.h.Path())) != 1 {
			t.Fatalf("%s: damage was not reported", name)
		}
	}
}
