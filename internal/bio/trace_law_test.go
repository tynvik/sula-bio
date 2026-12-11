package bio

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

func TestTraceEntryAndLawBidirectionalProvenance(t *testing.T) {
	h, cfg, svc := freshLedger(t, "trace-law-e2e")
	ctx := context.Background()

	// Seed session for both explicit evidence and suggested-session matching.
	for i, turn := range []struct{ role, content string }{
		{"user", "We must enforce strict TLS 1.3 minimum on all edge listeners."},
		{"assistant", "Agreed: disabling TLS 1.2 prevents downgrade attacks on edge gateways."},
		{"user", "Also archive legacy backup scripts weekly with immutable checksums."},
	} {
		if _, err := svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      "sess-tls-policy",
			Role:           turn.role,
			Content:        turn.content,
			IdempotencyKey: "tls-turn-" + string(rune('1'+i)),
			Timestamp:      time.Date(2026, 12, 5, 10, i, 0, 0, time.UTC).Format(time.RFC3339),
			Title:          "Edge TLS 1.3 Hardening Review",
			Topic:          "security",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Create entry E1 grounded in session turn 1-2.
	e1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "decision", Topic: "security", Title: "Edge gateways require TLS 1.3 minimum",
		Body: "All public edge gateways reject TLS 1.2 handshakes.", SourceType: "told:human",
		EvidenceRefs:   []string{"session:sess-tls-policy#turn:1-2"},
		IdempotencyKey: "trace-law-e1",
		EventTime:      EventTime{Time: "2026-12-05T10:05:00Z", Precision: "second", Basis: "told"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Add Law 1 referencing entry E1.
	law1Add, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", Scope: "security", Text: "Never allow TLS below 1.3 on edge gateways",
		Why: "prevent downgrade", SourceRefs: []string{"entry:" + e1.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Edit Law 1 to create a 2-event causal DAG history.
	ledger1, err := ReadLawLedger(h, cfg)
	if err != nil {
		t.Fatal(err)
	}
	law1Rev := ledger1.Laws[law1Add.ID].ExpectRev
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "edit", LawID: law1Add.ID, ExpectRev: law1Rev, Scope: "security",
		Text: "Never allow TLS below 1.3 on any external gateway", Why: "broaden scope",
		SourceRefs: []string{"entry:" + e1.ID},
	}); err != nil {
		t.Fatal(err)
	}

	// Add entries citing Law 1 via evidence_refs, tags, title, and body!
	eCiteEv, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "security", Title: "Gateway audit checklist",
		Body: "Verified compliance with edge policy.", SourceType: "told:agent",
		EvidenceRefs:   []string{"law:" + law1Add.ID},
		IdempotencyKey: "trace-law-ecite-ev",
	})
	if err != nil {
		t.Fatal(err)
	}
	eCiteBody, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
		Kind: "fact", Topic: "operations", Title: "Nginx config rollout",
		Body: "Updated nginx ssl_protocols per " + law1Add.ID + " requirement.", SourceType: "told:agent",
		Tags:           []string{"nginx", "law:" + law1Add.ID},
		IdempotencyKey: "trace-law-ecite-body",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. entry:<full> and entry:<prefix> routing + empty "entry:" rejection.
	trEntryPrefixed, err := svc.Trace(h, cfg, TraceOptions{Target: "entry:" + eCiteEv.ID})
	if err != nil {
		t.Fatalf("trace entry:<full>: %v", err)
	}
	if trEntryPrefixed.Direction != "entry" || trEntryPrefixed.Entry == nil || trEntryPrefixed.Entry.ID != eCiteEv.ID {
		t.Fatalf("unexpected entry:<full> result: %+v", trEntryPrefixed)
	}
	// Reverse bidirectional link: eCiteEv cites law:<law1> in evidence_refs -> RelatedLaws includes law1!
	if len(trEntryPrefixed.RelatedLaws) != 1 || trEntryPrefixed.RelatedLaws[0].ID != law1Add.ID {
		t.Fatalf("expected RelatedLaws to include cited law %s, got %+v", law1Add.ID, trEntryPrefixed.RelatedLaws)
	}
	trEntryPrefix, err := svc.Trace(h, cfg, TraceOptions{Target: "entry:" + e1.ID[:14]})
	if err != nil || trEntryPrefix.Entry == nil || trEntryPrefix.Entry.ID != e1.ID {
		t.Fatalf("trace entry:<prefix> failed: res=%+v err=%v", trEntryPrefix, err)
	}
	if _, err := svc.Trace(h, cfg, TraceOptions{Target: "entry:"}); err == nil || ErrorPayload(err).Code != ErrInvalidRequest {
		t.Fatalf("empty entry: should fail E_INVALID_REQUEST, got %v", err)
	}
	if _, err := svc.Trace(h, cfg, TraceOptions{Target: "law:"}); err == nil || ErrorPayload(err).Code != ErrInvalidRequest {
		t.Fatalf("empty law: should fail E_INVALID_REQUEST, got %v", err)
	}

	// 2. law:<full>, bare L-<full>, law:<prefix>, bare L-<prefix>.
	for _, target := range []string{"law:" + law1Add.ID, law1Add.ID, "law:" + law1Add.ID[:7], law1Add.ID[:7]} {
		trLaw, err := svc.Trace(h, cfg, TraceOptions{Target: target})
		if err != nil {
			t.Fatalf("trace %q failed: %v", target, err)
		}
		if trLaw.Direction != "law" || trLaw.Law == nil || trLaw.Law.LawID != law1Add.ID {
			t.Fatalf("trace %q unexpected summary: %+v", target, trLaw)
		}
		if trLaw.Law.Status != "active" || !trLaw.Law.Enforced || trLaw.Law.Scope != "security" {
			t.Fatalf("trace %q unexpected law state: %+v", target, trLaw.Law)
		}
		if len(trLaw.Law.Texts) != 1 || !strings.Contains(trLaw.Law.Texts[0], "external gateway") {
			t.Fatalf("trace %q unexpected law texts: %+v", target, trLaw.Law.Texts)
		}
		if len(trLaw.LawEvents) != 2 || trLaw.LawEvents[0].Op != "add" || trLaw.LawEvents[1].Op != "edit" {
			t.Fatalf("trace %q expected ordered [add, edit] DAG events, got %+v", target, trLaw.LawEvents)
		}
		if len(trLaw.RelatedEntries) != 3 {
			t.Fatalf("trace %q expected 3 related entries (e1, eCiteEv, eCiteBody), got %d: %+v", target, len(trLaw.RelatedEntries), trLaw.RelatedEntries)
		}
		gotEntryIDs := map[string]bool{}
		for _, re := range trLaw.RelatedEntries {
			gotEntryIDs[re.ID] = true
		}
		for _, wantID := range []string{e1.ID, eCiteEv.ID, eCiteBody.ID} {
			if !gotEntryIDs[wantID] {
				t.Fatalf("trace %q missing related entry %s in %+v", target, wantID, trLaw.RelatedEntries)
			}
		}
		// Session evidence inherited from related entry e1!
		if len(trLaw.SessionEvidence) != 1 || trLaw.SessionEvidence[0].SessionID != "sess-tls-policy" {
			t.Fatalf("trace %q expected session evidence from related entry e1, got %+v", target, trLaw.SessionEvidence)
		}
	}

	// 3. Ambiguous prefix "L-" across >=2 laws returns E_ENTITY_AMBIGUOUS; unknown returns E_ENTITY_NOT_FOUND.
	law2Add, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "add", Scope: "ops", Text: "Archive legacy backup scripts weekly with immutable checksums",
		Why: "auditability",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Trace(h, cfg, TraceOptions{Target: "law:L-"}); err == nil || ErrorPayload(err).Code != ErrEntityAmbiguous {
		t.Fatalf("ambiguous law prefix should return E_ENTITY_AMBIGUOUS, got %v", err)
	}
	if _, err := svc.Trace(h, cfg, TraceOptions{Target: "law:L-zzzzzzzzzz"}); err == nil || ErrorPayload(err).Code != ErrEntityNotFound {
		t.Fatalf("unknown law should return E_ENTITY_NOT_FOUND, got %v", err)
	}

	// 4. Law without explicit session evidence auto-populates SuggestedSessions!
	trLaw2, err := svc.Trace(h, cfg, TraceOptions{Target: "law:" + law2Add.ID})
	if err != nil {
		t.Fatalf("trace law2: %v", err)
	}
	if len(trLaw2.SessionEvidence) != 0 || len(trLaw2.SuggestedSessions) == 0 {
		t.Fatalf("law2 without explicit session refs should populate suggested_sessions, got ev=%d sug=%+v", len(trLaw2.SessionEvidence), trLaw2.SuggestedSessions)
	}

	// 5. Retracted law still resolves via trace with Status="retracted", Enforced=false, full DAG history.
	ledger2, _ := ReadLawLedger(h, cfg)
	if _, err := svc.ApplyLaw(ctx, h, cfg.EntityID, LawOp{
		Action: "retract", LawID: law2Add.ID, ExpectRev: ledger2.Laws[law2Add.ID].ExpectRev, Why: "replaced",
	}); err != nil {
		t.Fatal(err)
	}
	trRetracted, err := svc.Trace(h, cfg, TraceOptions{Target: law2Add.ID})
	if err != nil {
		t.Fatalf("trace retracted law: %v", err)
	}
	if trRetracted.Law == nil || trRetracted.Law.Status != "retracted" || trRetracted.Law.Enforced || len(trRetracted.LawEvents) != 2 {
		t.Fatalf("unexpected retracted law trace: %+v", trRetracted)
	}

	// 6. Contested law (2 concurrent edits sharing same parent) -> Status="contested", 2 Texts, 2 Heads!
	ledger3, _ := ReadLawLedger(h, cfg)
	parentHash := ledger3.Laws[law1Add.ID].Frontier[0]
	for i, txt := range []string{"Contested variant Alpha TLS 1.3 only", "Contested variant Beta TLS 1.3 + mTLS"} {
		w, _, raw, err := BuildLawEventV4(cfg.EntityID, LawOp{
			Action: "edit", LawID: law1Add.ID, Scope: "security", Text: txt, Why: "fork",
		}, []string{parentHash}, time.Date(2026, 12, 6, 10, i, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(h.Path(), filepath.FromSlash(w.RelPath))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	trContested, err := svc.Trace(h, cfg, TraceOptions{Target: "law:" + law1Add.ID})
	if err != nil {
		t.Fatalf("trace contested law: %v", err)
	}
	if trContested.Law == nil || trContested.Law.Status != "contested" || !trContested.Law.Enforced || len(trContested.Law.Heads) != 2 || len(trContested.Law.Texts) != 2 {
		t.Fatalf("unexpected contested law trace: %+v", trContested.Law)
	}
}

func TestTraceProposalLawOnGovernedLedger(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	ledger := filepath.Join(base, "proj", ".sula-bio")
	os.MkdirAll(home, 0o700)
	os.MkdirAll(filepath.Join(ledger, "controllers"), 0o700)

	_, privCtrl, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pubCtrlLine, fpCtrl := SignSSHSIGEd25519(privCtrl, []byte("init"), SSHSIGNamespaceLawEvent)
	nextDig := DomainSHA256Digest(DomainNextKeys, []byte(`{"keys":["`+fpCtrl+`"],"threshold":1}`))
	ent, bioRaw, err := NewEntityV1(NewEntityV1Options{
		InitialName: "gov-proposal-trace",
		Kind:        "project",
		Inception: &InceptionV1{
			Keys:       []string{fpCtrl},
			Threshold:  1,
			NextDigest: nextDig,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(ledger, "FORMAT"), []byte(FormatHeaderV1), 0o600)
	os.WriteFile(filepath.Join(ledger, "bio.json"), bioRaw, 0o600)
	pkJSON, _ := json.Marshal(map[string]string{fpCtrl: pubCtrlLine})
	os.WriteFile(filepath.Join(ledger, "controllers", "pubkeys.json"), pkJSON, 0o600)

	// Write one unsigned proposal add event (non-controller -> Enforced=false).
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	wProp, lid, rawProp, err := BuildLawEventV4(ent.EntityID, LawOp{
		Action: "add", Scope: "core", Text: "Proposed unsigned agent law candidate", Why: "agent suggestion", Actor: "agent-01",
	}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(ledger, filepath.FromSlash(wProp.RelPath))
	os.MkdirAll(filepath.Dir(dst), 0o700)
	os.WriteFile(dst, rawProp, 0o600)

	h, err := store.OpenHome(ledger, false, home)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	cfg, err := OpenConfig(h)
	if err != nil {
		t.Fatal(err)
	}
	HydrateConfig(h, &cfg)

	svc := &Service{BlocklistPath: filepath.Join(base, "absent")}
	tr, err := svc.Trace(h, cfg, TraceOptions{Target: "law:" + lid})
	if err != nil {
		t.Fatalf("trace proposal law failed: %v", err)
	}
	if tr.Direction != "law" || tr.Law == nil {
		t.Fatalf("unexpected proposal law trace: %+v", tr)
	}
	if tr.Law.Status != "proposal" || tr.Law.Enforced {
		t.Fatalf("expected Status=proposal Enforced=false, got %+v", tr.Law)
	}
	if len(tr.Law.Texts) != 1 || tr.Law.Texts[0] != "Proposed unsigned agent law candidate" {
		t.Fatalf("unexpected proposal texts: %+v", tr.Law.Texts)
	}
	if len(tr.LawEvents) != 1 || tr.LawEvents[0].Enforced {
		t.Fatalf("expected 1 unenforced proposal event, got %+v", tr.LawEvents)
	}
}
