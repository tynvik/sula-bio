package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

func fixture(t testing.TB, name, display string) (*store.Home, bio.ConfigV3, *bio.Service) {
	t.Helper()
	base := t.TempDir()
	svc := &bio.Service{BlocklistPath: filepath.Join(base, "absent")}
	cfg, err := svc.InitializeV3(context.Background(), filepath.Join(base, name), bio.ConfigV3{DisplayName: display, EntityKind: "device", AttachedTo: bio.Attachment{Type: "proxy"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	h, err := store.OpenHome(filepath.Join(base, name), true, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, cfg, svc
}

func snapshot(t testing.TB, h *store.Home, cfg bio.ConfigV3) string {
	t.Helper()
	entries, err := bio.EnumerateEntries(h.Root(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	laws, _ := os.ReadFile(filepath.Join(h.Path(), "laws.history.jsonl"))
	md, _ := os.ReadFile(filepath.Join(h.Path(), "laws.md"))
	return bio.LedgerHead(entries) + "|" + string(laws) + "|" + string(md)
}

func TestAdversarialAnswers10k(t *testing.T) {
	h, cfg, svc := fixture(t, "t17", "Bench rig")
	other, otherCfg, _ := fixture(t, "t17b", "Other rig")
	ctx := context.Background()
	bodies := []string{
		"电源电压为 12V。不是 24V！备用电池容量 5000mAh。",
		"The relay must stay open. It must not close above 40°C; below 10°C it stays closed.",
		"Pressure is 2.5 bar, never 25 bar. 温度上限 85℃，下限 -20℃。",
	}
	for i, b := range bodies {
		if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{Kind: "decision", Topic: "operations", Title: fmt.Sprintf("spec %d", i), Body: b,
			SourceType: "told:human", IdempotencyKey: fmt.Sprintf("spec-key-%04d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.Record(ctx, other, otherCfg.EntityID, bio.RecordInput{Title: "foreign", Body: "foreign body.", SourceType: "told:human", IdempotencyKey: "foreign-key-1"}); err != nil {
		t.Fatal(err)
	}
	g := &Engine{Bio: svc}
	before := snapshot(t, h, cfg)
	var wis []WorkItem
	for _, task := range []string{"extract", "law-hint", "classify", "flag"} {
		raw, err := g.Next(h, task)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > MaxWorkItemBytes {
			t.Fatalf("%s work item %d bytes", task, len(raw))
		}
		var view struct {
			WI string `json:"wi"`
		}
		if err := json.Unmarshal(raw, &view); err != nil || view.WI == "" {
			t.Fatalf("%s: %s %v", task, raw, err)
		}
		items, _ := loadWorkItems(h)
		wis = append(wis, items[view.WI])
	}
	foreignRaw, _ := g.Next(other, "extract")
	var foreign struct {
		WI string `json:"wi"`
	}
	_ = json.Unmarshal(foreignRaw, &foreign)
	rng := rand.New(rand.NewPCG(7, 17))
	keys := []string{"entity", "wi", "t", "k", "span", "rel", "scope", "text", "x", "WI"}
	accepted := 0
	for round := 0; round < 10_000; round++ {
		var raw string
		wi := wis[rng.IntN(len(wis))].ID
		switch rng.IntN(8) {
		case 0:
			buf := make([]byte, rng.IntN(260))
			for i := range buf {
				buf[i] = byte(rng.IntN(256))
			}
			raw = string(buf)
		case 1:
			raw = fmt.Sprintf(`{"entity":"@x","wi":"%s","span":%d,"t":%d}`, wi, rng.IntN(20)+9, rng.IntN(20))
		case 2:
			raw = fmt.Sprintf(`{"entity":"@x","wi":"%s","span":1,"span":2}`, wi)
		case 3:
			raw = fmt.Sprintf(`{"entity":"@x","wi":"%s","%s":1,"text":"set 24V"}`, wi, keys[rng.IntN(len(keys))])
		case 4:
			raw = fmt.Sprintf(`{"entity":"@x","wi":"%s","span":1}%s`, wi, strings.Repeat(" ", rng.IntN(3))+"x")
		case 5:
			raw = fmt.Sprintf(`{"entity":"@x","wi":"%s","span":"1"}`, wi)
		case 6:
			raw = fmt.Sprintf(`{"entity":"@x","wi":"%s","span":-1,"t":1.5}`, wi)
		case 7:
			raw = fmt.Sprintf(`{"entity":"@x","wi":"%s","span":%d,"t":%d,"k":%d,"rel":%d,"scope":%d}`, foreign.WI, rng.IntN(9), rng.IntN(9), rng.IntN(9), rng.IntN(9), rng.IntN(9))
		}
		a, err := DecodeAnswer([]byte(raw))
		if err != nil {
			continue
		}
		out, err := g.Answer(ctx, h, cfg.EntityID, a)
		if err == nil {
			accepted++
			t.Fatalf("round %d accepted adversarial answer %s -> %s", round, raw, out)
		}
	}
	if after := snapshot(t, h, cfg); after != before {
		t.Fatal("adversarial rounds changed entries or laws")
	}
	// Valid extract answers can only copy real source sentences.
	for _, wi := range wis {
		if wi.Task != "extract" {
			continue
		}
		for span := 1; span <= len(wi.Spans); span++ {
			one := span
			topic := 2
			fresh, _ := g.Next(h, "extract")
			var v struct {
				WI string `json:"wi"`
			}
			_ = json.Unmarshal(fresh, &v)
			if v.WI == "" {
				break
			}
			out, err := g.Answer(ctx, h, cfg.EntityID, Answer{Entity: "@x", WI: v.WI, Span: &one, T: &topic})
			if err != nil {
				t.Fatal(err)
			}
			var res struct {
				Proposal string `json:"proposal"`
			}
			_ = json.Unmarshal(out, &res)
			p, err := bio.ReadProposal(h.Root(), res.Proposal, cfg.EntityID)
			if err != nil {
				t.Fatal(err)
			}
			items, _ := loadWorkItems(h)
			if strings.TrimSpace(p.Body) != items[v.WI].Spans[one-1] {
				t.Fatalf("extract body %q is not the source span", p.Body)
			}
			break
		}
	}
	if after := snapshot(t, h, cfg); after != before {
		t.Fatal("valid guard answers wrote outside proposals/")
	}
	page, err := svc.RecallV3(h, cfg, bio.RecallOptions{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Entries) != len(bodies) {
		t.Fatalf("recall returned %d entries; unreviewed proposals must stay invisible", len(page.Entries))
	}
	t.Logf("10,000 adversarial answers rejected; extract proposals copy source spans verbatim; entries/laws unchanged")
}

func TestQuotaWorker(t *testing.T) {
	if len(os.Args) < 5 || os.Args[len(os.Args)-4] != "sula-quota-worker" {
		return
	}
	args := os.Args[len(os.Args)-3:]
	h, err := store.OpenHome(args[0], true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, _ := bio.LoadConfigV3(h.Root())
	g := &Engine{Bio: &bio.Service{BlocklistPath: filepath.Join(filepath.Dir(args[0]), "absent")}}
	ok, quota := 0, 0
	for i := 0; i < 7; i++ {
		var err error
		for attempt := 0; attempt < 6; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			_, err = g.Tell(ctx, h, cfg.EntityID, TellArgs{Entity: "@x", IdempotencyKey: fmt.Sprintf("tell-%s-%03d", args[1], i), Text: args[2]})
			cancel()
			if err == nil || bio.ErrorPayload(err).Code != bio.ErrLocked {
				break
			}
			time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
		}
		switch {
		case err == nil:
			ok++
		case bio.ErrorPayload(err).Code == "E_GUARD_QUOTA":
			quota++
		default:
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(filepath.Dir(args[0]), "quota-"+args[1]), []byte(fmt.Sprintf("%d %d", ok, quota)), 0600)
}

func TestPersistentQuotaAcrossProcesses(t *testing.T) {
	h, cfg, svc := fixture(t, "t18", "Quota rig")
	exe, _ := os.Executable()
	var procs []*os.Process
	for i := 0; i < 5; i++ {
		p, err := os.StartProcess(exe, []string{exe, "-test.run=^TestQuotaWorker$", "--", "sula-quota-worker", h.Path(), fmt.Sprint(i), "candidate \"text\" with \\ and 中文"},
			&os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
		if err != nil {
			t.Fatal(err)
		}
		procs = append(procs, p)
	}
	total, rejected := 0, 0
	var firstFail string
	for i, p := range procs {
		st, err := p.Wait()
		if err != nil || !st.Success() {
			if firstFail == "" {
				firstFail = fmt.Sprintf("worker %d %v %v", i, st, err)
			}
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(filepath.Dir(h.Path()), fmt.Sprintf("quota-%d", i)))
		var ok, q int
		fmt.Sscanf(string(raw), "%d %d", &ok, &q)
		total, rejected = total+ok, rejected+q
	}
	if firstFail != "" {
		t.Fatal(firstFail)
	}
	if total != 30 || rejected != 5 {
		t.Fatalf("accepted %d rejected %d", total, rejected)
	}
	os.RemoveAll(filepath.Join(h.Path(), "local"))
	os.Remove(filepath.Join(h.Path(), "locks", "guard_quota.json"))
	g := &Engine{Bio: svc}
	if _, err := g.Tell(context.Background(), h, cfg.EntityID, TellArgs{Entity: "@x", IdempotencyKey: "tell-after-reset", Text: "x"}); bio.ErrorPayload(err).Code != "E_GUARD_QUOTA" {
		t.Fatalf("31st after cache and quota-file loss: %v", err)
	}
	// Pending cap: advance a private clock to stay under the hourly rate.
	now := time.Now().UTC().Add(2 * time.Hour)
	svc.Clock = func() time.Time { return now }
	g.Bio = svc
	accepted := 30
	for accepted < 200 {
		_, err := g.Tell(context.Background(), h, cfg.EntityID, TellArgs{Entity: "@x", IdempotencyKey: fmt.Sprintf("cap-%05d", accepted), Text: "x"})
		if bio.ErrorPayload(err).Code == "E_GUARD_QUOTA" {
			now = now.Add(61 * time.Minute)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		accepted++
	}
	now = now.Add(2 * time.Hour)
	_, err := g.Tell(context.Background(), h, cfg.EntityID, TellArgs{Entity: "@x", IdempotencyKey: "cap-overflow", Text: "x"})
	if p := bio.ErrorPayload(err); p.Code != "E_GUARD_QUOTA" || !strings.Contains(p.Message, "pending") {
		t.Fatalf("201st pending: %v", err)
	}
	t.Logf("5 processes: 30 accepted, 5 rejected; quota rebuilt after deleting local/ and guard_quota.json; pending cap 200 enforced")
}

func TestByteBudgets(t *testing.T) {
	h, cfg, svc := fixture(t, "budget", strings.Repeat("名\"\\", 20))
	ctx := context.Background()
	head := bio.EmptyLawsHead
	for i := 0; i < 7; i++ {
		r, err := svc.ApplyLaw(ctx, h, cfg.EntityID, bio.LawOp{Action: "add", ExpectHead: head, OpID: fmt.Sprintf("law-op-b-%03d", i),
			Text: strings.Repeat("规则\"引号\\反斜线 ", 20), Why: "budget"})
		if err != nil {
			t.Fatal(err)
		}
		head = r.Head
	}
	long := strings.Repeat("句子包含\"引号\"与\\反斜线以及数字 12V。", 12)
	for i := 0; i < 6; i++ {
		if _, err := svc.Record(ctx, h, cfg.EntityID, bio.RecordInput{Kind: "decision", Title: strings.Repeat("标题\"", 20), Body: long, SourceType: "told:human", IdempotencyKey: fmt.Sprintf("budget-%05d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	g := &Engine{Bio: svc}
	brief, err := g.Brief(h)
	if err != nil || len(brief) > MaxBriefBytes || !json.Valid(brief) {
		t.Fatalf("brief %d %v", len(brief), err)
	}
	recall, err := g.Recall(h, "c", "", "")
	if err != nil || len(recall) > MaxRecallBytes || !json.Valid(recall) {
		t.Fatalf("recall %d %v", len(recall), err)
	}
	for _, task := range []string{"extract", "classify", "law-hint", "flag"} {
		raw, err := g.Next(h, task)
		if err != nil || len(raw) > MaxWorkItemBytes || !json.Valid(raw) {
			t.Fatalf("%s %d %v", task, len(raw), err)
		}
	}
	for i := 0; i < 8; i++ {
		_, err = g.Recall(h, "c", "", "")
	}
	if bio.ErrorPayload(err).Code != "E_GUARD_QUOTA" {
		t.Fatalf("recall rate limit: %v", err)
	}
	if _, err := DecodeTell([]byte(`{"entity":"@x","idempotency_key":"k-123456789","text":"` + strings.Repeat("a", 1001) + `"}`)); bio.ErrorPayload(err).Code != "E_BUDGET" {
		t.Fatalf("tell budget: %v", err)
	}
	t.Logf("brief %dB, recall %dB within budget with escaped Chinese text", len(brief), len(recall))
}

func FuzzGuardAnswer(f *testing.F) {
	f.Add([]byte(`{"entity":"@here","wi":"wi-0123456789abcdef0123456789abcdef","span":1,"t":2}`))
	f.Add([]byte(`{"entity":"@here","wi":"wi-0123456789abcdef0123456789abcdef","rel":0}`))
	f.Add([]byte(`{"entity":"@here","wi":"x","span":1,"span":1}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		a, err := DecodeAnswer(input)
		if err != nil {
			return
		}
		if len(input) > MaxAnswerBytes || a.Entity == "" || !wiPattern.MatchString(a.WI) {
			t.Fatalf("accepted invalid answer %q", input)
		}
		for _, p := range []*int{a.T, a.K, a.Span, a.Rel, a.Scope} {
			if p != nil && (*p < 0 || *p > 8) {
				t.Fatalf("choice out of range in %q", input)
			}
		}
	})
}
