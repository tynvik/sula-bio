package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func journalRec(rel, body string) JournalRecord {
	return JournalRecord{
		EID: "e2test", Format: JournalRecordFormat, Published: true, RelPath: rel,
		RawB64: "eA==", Seal: ComputeRawSeal([]byte(body)), Status: JournalStatusCommitted,
		TS: "2026-12-24T00:00:00Z",
	}
}

func openPrivate(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, dir
}

func TestJournalAppendDropsTornTail(t *testing.T) {
	pr, dir := openPrivate(t)
	if _, err := AppendJournalRecord(pr, nil, journalRec("entries/aa/one.md", "1")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "journal", "2026-12.jsonl")
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Longer than one scan chunk, so the backwards search has to loop.
	if _, err := f.WriteString(`{"eid":"` + strings.Repeat("x", 200<<10)); err != nil {
		t.Fatal(err)
	}
	f.Close()

	recs, skipped, err := ReadJournalReport(pr)
	if err != nil || len(recs) != 1 || len(skipped) != 1 {
		t.Fatalf("torn tail must not hide healthy records: recs=%d skipped=%v err=%v", len(recs), skipped, err)
	}
	if _, err := AppendJournalRecord(pr, nil, journalRec("entries/aa/two.md", "2")); err != nil {
		t.Fatal(err)
	}
	recs, skipped, err = ReadJournalReport(pr)
	if err != nil || len(recs) != 2 || len(skipped) != 0 {
		t.Fatalf("append after a torn tail must stay readable: recs=%d skipped=%v err=%v", len(recs), skipped, err)
	}
}

func TestJournalRotatesInOrder(t *testing.T) {
	pr, dir := openPrivate(t)
	defer func(old int64) { journalRotateBytes = old }(journalRotateBytes)
	journalRotateBytes = 700
	for i := range 12 {
		if _, err := AppendJournalRecord(pr, nil, journalRec(fmt.Sprintf("entries/aa/%02d.md", i), "x")); err != nil {
			t.Fatal(err)
		}
	}
	vols, _ := filepath.Glob(filepath.Join(dir, "journal", "*.jsonl"))
	if len(vols) < 3 {
		t.Fatalf("expected several volumes, got %v", vols)
	}
	recs, err := ReadJournal(pr)
	if err != nil || len(recs) != 12 {
		t.Fatalf("recs=%d err=%v", len(recs), err)
	}
	for i, r := range recs {
		if want := fmt.Sprintf("entries/aa/%02d.md", i); r.RelPath != want {
			t.Fatalf("record %d out of order: %s", i, r.RelPath)
		}
	}
}

func TestMirrorIsNotAnUnpublishedWrite(t *testing.T) {
	pr, _ := openPrivate(t)
	shared, _ := openPrivate(t)
	r := journalRec("entries/aa/gone.md", "1")
	r.Mirror = true
	if _, err := AppendJournalRecord(pr, nil, r); err != nil {
		t.Fatal(err)
	}
	missing, err := FindUnpublishedJournal(shared, pr, "e2test", JournalScope{})
	if err != nil || len(missing) != 0 {
		t.Fatalf("a mirror must not resurrect a deliberately deleted file: %v err=%v", missing, err)
	}
}

func writeLease(t *testing.T, dir string, rec LeaseRecord) {
	t.Helper()
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, leaseFileName), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func futureLease(seq uint64) LeaseRecord {
	ts := time.Now().UTC().AddDate(100, 0, 0).Format(time.RFC3339Nano)
	return LeaseRecord{Format: leaseFormat, Token: strings.Repeat("a", 32), Seq: seq, PID: 1, HostID: "other-host", AcquiredUTC: ts, HeartbeatUTC: ts, TTLSec: 60}
}

func TestFutureDatedLease(t *testing.T) {
	defer func(old time.Duration) { leaseMonotonicObserveWindow = old }(leaseMonotonicObserveWindow)
	leaseMonotonicObserveWindow = 300 * time.Millisecond

	t.Run("dead holder is reclaimed", func(t *testing.T) {
		root, dir := openPrivate(t)
		writeLease(t, dir, futureLease(7))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		l, ok, err := AcquireDirLock(ctx, root, nil, 0o600, -1, false)
		if err != nil || !ok {
			t.Fatalf("lock stayed stuck behind a future-dated lease: ok=%v err=%v", ok, err)
		}
		if l.seq.Load() <= 7 {
			t.Fatalf("fencing sequence went backwards: %d", l.seq.Load())
		}
		l.Release()
	})

	t.Run("live holder with a fast clock keeps the lock", func(t *testing.T) {
		root, dir := openPrivate(t)
		writeLease(t, dir, futureLease(1))
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			for seq := uint64(2); ; seq++ {
				select {
				case <-stop:
					return
				case <-time.After(60 * time.Millisecond):
					raw, _ := json.Marshal(futureLease(seq))
					tmp := filepath.Join(dir, ".hb-test")
					if os.WriteFile(tmp, append(raw, '\n'), 0o600) == nil {
						_ = os.Rename(tmp, filepath.Join(dir, leaseFileName))
					}
				}
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		l, ok, _ := AcquireDirLock(ctx, root, nil, 0o600, -1, false)
		close(stop)
		<-done
		if ok {
			l.Release()
			t.Fatal("took the lock from a holder that was still advancing its lease")
		}
	})
}
