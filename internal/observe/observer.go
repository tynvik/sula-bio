package observe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

type Group struct {
	Complete bool              `json:"complete"`
	Values   map[string]string `json:"values,omitempty"`
	Reason   string            `json:"reason,omitempty"`
}
type Sample struct {
	Adapter   string            `json:"adapter"`
	TakenAt   time.Time         `json:"taken_at"`
	Groups    map[string]Group  `json:"groups"`
	Transient map[string]string `json:"transient,omitempty"`
}
type TraceItem struct {
	SourceKey, Kind, Topic, Title, Body string
	Event                               bio.EventTime
	Evidence, Tags                      []string
}
type Cursor struct {
	EntityID  string `json:"entity_id"`
	Adapter   string `json:"adapter"`
	StartOID  string `json:"start_oid,omitempty"`
	NextOID   string `json:"next_oid,omitempty"`
	BudgetVer int    `json:"budget_ver"`
	Completed bool   `json:"completed"`
	TagOffset int    `json:"tag_offset,omitempty"`
	Phase     string `json:"phase,omitempty"`
	StopOID   string `json:"stop_oid,omitempty"`
}
type TraceBatch struct {
	Items         []TraceItem `json:"items"`
	Next          Cursor      `json:"next"`
	Done          bool        `json:"done"`
	SkippedReason string      `json:"skipped_reason,omitempty"`
	Created       int         `json:"created"`
}
type SubjectEnv struct {
	Entity     bio.ConfigV3
	SubjectDir string
	Runner     safeexec.Runner
	Now        func() time.Time
}
type Observer interface {
	ID() string
	Sample(context.Context, SubjectEnv) (Sample, error)
}
type Historian interface {
	ID() string
	Page(context.Context, SubjectEnv, Cursor, int) (TraceBatch, error)
}

func Subject(cfg bio.ConfigV3) SubjectEnv {
	return SubjectForHome(cfg, "")
}

func SubjectForHome(cfg bio.ConfigV3, ledgerRoot string) SubjectEnv {
	return SubjectEnv{Entity: cfg, SubjectDir: cfg.ResolveSubjectPath(ledgerRoot), Runner: safeexec.SystemRunner{}, Now: time.Now}
}
func (env SubjectEnv) instant() time.Time {
	if env.Now == nil {
		return time.Now().UTC()
	}
	return env.Now().UTC()
}
func (env SubjectEnv) run(ctx context.Context, req safeexec.Request) (safeexec.Output, error) {
	runner := env.Runner
	if runner == nil {
		runner = safeexec.SystemRunner{}
	}
	return runner.Run(ctx, req)
}
func adapters(env SubjectEnv) []Observer {
	switch env.Entity.EntityKind {
	case "machine", "server":
		return []Observer{hostObserver{}}
	case "directory":
		return []Observer{treeObserver{}}
	case "project", "git-branch":
		return []Observer{treeObserver{}, gitObserver{}}
	case "volume":
		return []Observer{volumeObserver{}, treeObserver{}}
	default:
		return []Observer{proxyObserver{}}
	}
}

func SampleSubject(ctx context.Context, cfg bio.ConfigV3) (Sample, error) {
	return SampleSubjectAt(ctx, cfg, "")
}

func SampleSubjectAt(ctx context.Context, cfg bio.ConfigV3, ledgerRoot string) (Sample, error) {
	env := SubjectForHome(cfg, ledgerRoot)
	observers := adapters(env)
	sample := Sample{Adapter: observers[0].ID(), TakenAt: env.instant(), Groups: map[string]Group{}, Transient: map[string]string{}}
	for _, observer := range observers {
		next, err := observer.Sample(ctx, env)
		if err != nil {
			return sample, err
		}
		maps.Copy(sample.Groups, next.Groups)
		maps.Copy(sample.Transient, next.Transient)
	}
	return sample, nil
}
func DiffGroups(previous map[string]Group, next map[string]Group) (map[string]Group, []Change) {
	merged := maps.Clone(previous)
	if merged == nil {
		merged = map[string]Group{}
	}
	var changes []Change
	for name, group := range next {
		if !group.Complete {
			group.Values = previous[name].Values
			merged[name] = group
			continue
		}
		before := previous[name].Values
		for key, value := range group.Values {
			if old, ok := before[key]; !ok || old != value {
				var oldValue *string
				if ok {
					oldValue = &old
				}
				changes = append(changes, Change{Field: key, Before: oldValue, After: &value})
			}
		}
		for key, old := range before {
			if _, ok := group.Values[key]; !ok {
				changes = append(changes, Change{Field: key, Before: &old})
			}
		}
		merged[name] = group
	}
	slices.SortFunc(changes, func(a, b Change) int { return strings.Compare(a.Field, b.Field) })
	return merged, changes
}
func MarshalSample(sample Sample) string { raw, _ := json.Marshal(sample); return string(raw) }

type ObservationResult struct {
	Sample  Sample   `json:"sample"`
	Changes []Change `json:"changes"`
	EntryID string   `json:"entry_id,omitempty"`
	Refresh string   `json:"refresh,omitempty"`
}

type snapshot struct {
	Adapter    string            `json:"adapter"`
	Groups     map[string]Group  `json:"groups"`
	Incomplete map[string]string `json:"incomplete_groups,omitempty"`
}

func latestSnapshot(h *store.Home, cfg bio.ConfigV3) (string, map[string]Group, error) {
	entries, err := bio.EnumerateEntries(h.Root(), cfg)
	if err != nil {
		return "", nil, err
	}
	slices.SortFunc(entries, func(a, b bio.EntryV3) int { return bio.CompareEntries(a, b, "recorded") })
	for _, entry := range entries {
		if entry.SourceType != "observed" || entry.Kind != "observation" {
			continue
		}
		var current snapshot
		if err := json.Unmarshal([]byte(entry.Body), &current); err != nil {
			return "", nil, err
		}
		if current.Groups != nil {
			return entry.ID, current.Groups, nil
		}
		var old struct {
			Observed map[string]string `json:"observed"`
			Snapshot map[string]string `json:"snapshot"`
		}
		if err := json.Unmarshal([]byte(entry.Body), &old); err != nil {
			return "", nil, err
		}
		if old.Observed == nil {
			old.Observed = old.Snapshot
		}
		groups := map[string]Group{}
		for key, value := range old.Observed {
			group, newKey, newValue, ok := MapLegacyKey(cfg.EntityKind, key, value)
			if !ok {
				continue
			}
			g := groups[group]
			if g.Values == nil {
				g.Values = map[string]string{}
			}
			g.Values[newKey] = newValue
			groups[group] = g
		}
		return entry.ID, groups, nil
	}
	return "", nil, nil
}

func MapLegacyKey(entityKind, key, value string) (group, newKey, newValue string, ok bool) {
	switch key {
	case "branch", "head":
		return "git_refs", "git." + key, value, true
	case "kernel":
		return "identity", "host.kernel", value, true
	case "dirty", "tailscale", "os", "top_level_sha256":
		return "", "", "", false
	}
	if manifest, ok := strings.CutPrefix(key, "sha256 "); ok {
		return "manifests", "manifests." + manifest, value, true
	}
	if key, ok := strings.CutPrefix(key, "attribute "); ok {
		return "attributes", "proxy.attr." + key, value, true
	}
	return "legacy-retired", "", "", false
}

func ObserveSubject(ctx context.Context, s *bio.Service, h *store.Home, cfg bio.ConfigV3, apply, flush, attempt bool) (ObservationResult, error) {
	var out ObservationResult
	base, before, err := latestSnapshot(h, cfg)
	if err != nil {
		return out, err
	}
	out.Sample, err = SampleSubjectAt(ctx, cfg, h.Path())
	if err != nil {
		return out, err
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	p, err := s.PolicyFor(h)
	if err != nil {
		return out, err
	}
	for name, group := range out.Sample.Groups {
		mapped := map[string]string{}
		for k, v := range group.Values {
			mapped[p.Redact(k).Text] = p.Redact(v).Text
		}
		group.Values = mapped
		group.Reason = p.Redact(group.Reason).Text
		out.Sample.Groups[name] = group
	}
	merged, changes := DiffGroups(before, out.Sample.Groups)
	out.Changes = changes
	if !apply {
		return out, nil
	}
	var baseline snapshot
	baseline.Adapter = out.Sample.Adapter
	baseline.Incomplete = map[string]string{}
	for key, g := range merged {
		if !g.Complete {
			baseline.Incomplete[key] = g.Reason
		}
	}
	accepted, err := debounce(ctx, h, cfg, before, merged, changes, out.Sample.TakenAt, flush)
	if err != nil {
		return out, err
	}
	baseline.Groups, out.Changes = accepted.groups, accepted.changes
	if len(out.Changes) == 0 {
		out.Refresh = "noop"
		return out, nil
	}
	data, err := json.Marshal(baseline)
	if err != nil {
		return out, err
	}
	req := bio.RecordInput{Kind: "observation", Topic: "observations", Title: fmt.Sprintf("%d observed changes", len(out.Changes)),
		Body: string(data), Actor: "sula-bio", Now: true}
	receipt, acquired, err := s.RecordObservation(ctx, h, cfg.EntityID, out.Sample.Adapter, base, req, attempt, func() (string, error) {
		id, _, err := latestSnapshot(h, cfg)
		return id, err
	})
	if err != nil {
		return out, err
	}
	if acquired {
		out.EntryID = receipt.ID
		out.Refresh = "committed"
	} else {
		out.Refresh = "skipped:busy"
	}
	return out, nil
}

func RunArchaeology(ctx context.Context, s *bio.Service, h *store.Home, cfg bio.ConfigV3, apply, reset bool, maxItems int) ([]TraceBatch, error) {
	if maxItems < 1 || maxItems > 1000 {
		return nil, errors.New("archaeology max must be 1..1000")
	}
	cur := map[string]Cursor{}
	if !reset {
		_ = readCache(h, "cursors.json", &cur)
		if cur == nil {
			cur = map[string]Cursor{}
		}
	}
	env := SubjectForHome(cfg, h.Path())
	var batches []TraceBatch
	remaining := maxItems
	// Give Git history priority over file birth traces when the budget is tight.
	current := adapters(env)
	slices.Reverse(current)
	for _, adapter := range current {
		historian, ok := adapter.(Historian)
		if !ok {
			continue
		}
		cursor := cur[historian.ID()]
		if cursor.EntityID != cfg.EntityID {
			cursor = Cursor{EntityID: cfg.EntityID, Adapter: historian.ID(), BudgetVer: 1}
		}
		for remaining > 0 && !cursor.Completed {
			batch, err := historian.Page(ctx, env, cursor, min(remaining, 200))
			if err != nil {
				return batches, err
			}
			batches = append(batches, batch)
			if apply {
				reqs := make([]bio.RecordInput, len(batch.Items))
				for i, item := range batch.Items {
					reqs[i] = bio.RecordInput{
						Kind: item.Kind, Topic: item.Topic, Title: item.Title, Body: item.Body, Actor: "sula-bio", Tags: item.Tags, EventTime: item.Event,
						IdempotencyKey: item.SourceKey, EvidenceRefs: item.Evidence,
					}
				}
				receipts, err := s.RecordTraceBatch(ctx, h, cfg.EntityID, historian.ID(), reqs)
				if err != nil {
					return batches, err
				}
				for _, receipt := range receipts {
					if !receipt.Replayed {
						batches[len(batches)-1].Created++
					}
				}
				cur[historian.ID()] = batch.Next
				if err := writeCache(h, "cursors.json", cur); err != nil {
					return batches, err
				}
			}
			remaining -= len(batch.Items)
			cursor = batch.Next
			if batch.Done || len(batch.Items) == 0 {
				break
			}
		}
	}
	return batches, nil
}

// OnboardArchaeologyReport summarizes bounded high-signal milestone archaeology
// executed during `sula-bio onboard` / `sula-bio init --bootstrap`.
type OnboardArchaeologyReport struct {
	ScannedCommits int      `json:"scanned_commits"`
	ScannedTags    int      `json:"scanned_tags"`
	Created        int      `json:"created"`
	Replayed       int      `json:"replayed"`
	SkippedReasons []string `json:"skipped_reasons,omitempty"`
}

var reMilestoneTitle = regexp.MustCompile(`(?i)\b(release|init|initial|architecture|breaking|migrate|migration|v\d+\.\d+)\b|feat!:`)

// RunOnboardArchaeology inspects up to maxCommits first-parent commits and tags
// and records ONLY high-signal milestones (initial root, up to 5 recent tags,
// and up to 3 milestone commits, falling back to HEAD on tiny repos) as `grain`
// so `= State` is never flooded with mundane daily commits.
func RunOnboardArchaeology(ctx context.Context, s *bio.Service, h *store.Home, cfg bio.ConfigV3, maxCommits int) (OnboardArchaeologyReport, error) {
	if maxCommits < 1 {
		maxCommits = 20
	}
	if maxCommits > 200 {
		maxCommits = 200
	}
	rep := OnboardArchaeologyReport{}
	env := SubjectForHome(cfg, h.Path())
	var gitAd gitObserver
	foundGit := false
	for _, a := range adapters(env) {
		if ga, ok := a.(gitObserver); ok {
			gitAd = ga
			foundGit = true
			break
		}
	}
	if !foundGit {
		return rep, nil
	}

	cur := Cursor{EntityID: cfg.EntityID, Adapter: gitAd.ID(), BudgetVer: 1}
	commitBatch, err := gitAd.Page(ctx, env, cur, maxCommits)
	if err != nil {
		return rep, err
	}
	if commitBatch.SkippedReason != "" {
		rep.SkippedReasons = append(rep.SkippedReasons, gitAd.ID()+": "+commitBatch.SkippedReason)
		return rep, nil
	}
	rep.ScannedCommits = len(commitBatch.Items)

	tagCur := Cursor{EntityID: cfg.EntityID, Adapter: gitAd.ID(), BudgetVer: 1, Phase: "tags"}
	tagBatch, tErr := gitAd.Page(ctx, env, tagCur, maxCommits)
	if tErr == nil {
		if tagBatch.SkippedReason != "" {
			rep.SkippedReasons = append(rep.SkippedReasons, "tags: "+tagBatch.SkippedReason)
		} else {
			rep.ScannedTags = len(tagBatch.Items)
		}
	}

	var selected []TraceItem
	seenKey := make(map[string]bool)
	addItem := func(it TraceItem) {
		if seenKey[it.SourceKey] {
			return
		}
		seenKey[it.SourceKey] = true
		selected = append(selected, it)
	}

	// 1. Up to 5 most recent tags (prefer annotated tags with known timestamps).
	if len(tagBatch.Items) > 0 {
		tags := slices.Clone(tagBatch.Items)
		slices.SortFunc(tags, func(a, b TraceItem) int {
			if a.Event.Time != b.Event.Time {
				return strings.Compare(b.Event.Time, a.Event.Time)
			}
			return strings.Compare(b.SourceKey, a.SourceKey)
		})
		for i := 0; i < len(tags) && i < 5; i++ {
			addItem(tags[i])
		}
	}

	// 2. Initial root commit (if reached within maxCommits) + up to 3 high-signal milestone commits.
	milestoneCount := 0
	for _, it := range commitBatch.Items {
		if strings.HasPrefix(it.SourceKey, "git:root:") {
			addItem(it)
			continue
		}
		if milestoneCount < 3 && reMilestoneTitle.MatchString(it.Title) {
			addItem(it)
			milestoneCount++
		}
	}

	// 3. If the repo has no tags and no milestone-titled commits yet, record HEAD so
	// cold-start repos still surface a clean carrier anchor.
	if len(selected) == 0 && len(commitBatch.Items) > 0 {
		addItem(commitBatch.Items[0])
	}

	capMax := min(maxCommits, 8)
	if len(selected) > capMax {
		selected = selected[:capMax]
	}
	if len(selected) == 0 {
		return rep, nil
	}

	reqs := make([]bio.RecordInput, len(selected))
	for i, item := range selected {
		reqs[i] = bio.RecordInput{
			Kind:           item.Kind,
			Topic:          item.Topic,
			TemporalLaw:    "grain",
			Title:          item.Title,
			Body:           item.Body,
			Actor:          "sula-bio",
			Tags:           item.Tags,
			EventTime:      item.Event,
			IdempotencyKey: item.SourceKey,
			EvidenceRefs:   item.Evidence,
		}
	}
	receipts, err := s.RecordTraceBatch(ctx, h, cfg.EntityID, gitAd.ID(), reqs)
	if err != nil {
		return rep, err
	}
	for _, r := range receipts {
		if r.Replayed {
			rep.Replayed++
		} else {
			rep.Created++
		}
	}
	return rep, nil
}

func readCache(h *store.Home, name string, v any) error {
	if h.CachePath() == "" {
		return os.ErrNotExist
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return err
	}
	defer root.Close()
	raw, err := store.ReadRegularBounded(root, name, 1<<20)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
func writeCache(h *store.Home, name string, v any) error {
	if h.CachePath() == "" {
		return errors.New("cache location unavailable")
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return h.WriteCacheFile(name, data)
}

// SummarizeSample renders a sample as short key=value lines, stable fields
// first and transient fields marked with '*' last, for describe's live block.
func SummarizeSample(sample Sample) string {
	var stable, incomplete, transient []string
	values := map[string]string{}
	for name, g := range sample.Groups {
		if !g.Complete {
			incomplete = append(incomplete, name)
			values["~"+name] = "incomplete:" + g.Reason
			continue
		}
		for k, v := range g.Values {
			stable = append(stable, k)
			values[k] = v
		}
	}
	for k, v := range sample.Transient {
		transient = append(transient, "*"+k)
		values["*"+k] = v
	}
	slices.Sort(stable)
	slices.Sort(incomplete)
	slices.Sort(transient)
	var b strings.Builder
	fmt.Fprintf(&b, "adapter %s\n", sample.Adapter)
	for _, k := range stable {
		fmt.Fprintf(&b, "- %s=%s\n", k, values[k])
	}
	for _, k := range incomplete {
		fmt.Fprintf(&b, "- %s=%s\n", k, values["~"+k])
	}
	for _, k := range transient {
		fmt.Fprintf(&b, "- %s=%s\n", k, values[k])
	}
	return b.String()
}

// SummarizeSampleCompact renders a high-signal, low-noise live summary for
// compact entity portraits: drops verbose 64-hex digest hashes and ephemeral
// high-port listeners (>=32768) while preserving branch/head/dirty/host/tool state.
func SummarizeSampleCompact(sample Sample) string {
	var stable, incomplete, transient []string
	values := map[string]string{}
	for name, g := range sample.Groups {
		if !g.Complete {
			incomplete = append(incomplete, name)
			values["~"+name] = "incomplete:" + g.Reason
			continue
		}
		for k, v := range g.Values {
			if isCompactNoisyLiveKey(k) {
				continue
			}
			if k == "git.head" && len(v) > 12 {
				v = v[:12]
			}
			stable = append(stable, k)
			values[k] = v
		}
	}
	for k, v := range sample.Transient {
		if isEphemeralListenerKey(k) || k == "host.uptime" {
			continue
		}
		transient = append(transient, "*"+k)
		values["*"+k] = v
	}
	slices.Sort(stable)
	slices.Sort(incomplete)
	slices.Sort(transient)
	var b strings.Builder
	fmt.Fprintf(&b, "adapter %s\n", sample.Adapter)
	for _, k := range stable {
		fmt.Fprintf(&b, "- %s=%s\n", k, values[k])
	}
	for _, k := range incomplete {
		fmt.Fprintf(&b, "- %s=%s\n", k, values["~"+k])
	}
	for _, k := range transient {
		fmt.Fprintf(&b, "- %s=%s\n", k, values[k])
	}
	return b.String()
}

func isCompactNoisyLiveKey(k string) bool {
	if strings.HasPrefix(k, "manifests.") || strings.HasPrefix(k, "host.mount.") || strings.HasPrefix(k, "network.") {
		return true
	}
	return k == "git.tags_sha256" || k == "tree.top_sha256" || isEphemeralListenerKey(k)
}

func isEphemeralListenerKey(k string) bool {
	portStr, ok := strings.CutPrefix(k, "host.listen.")
	if !ok {
		return false
	}
	port := 0
	for i := 0; i < len(portStr); i++ {
		c := portStr[i]
		if c < '0' || c > '9' {
			return false
		}
		port = port*10 + int(c-'0')
	}
	return port >= 32768
}

// RedactSample applies the ledger's redaction policy to every sample value.
func RedactSample(s *bio.Service, h *store.Home, sample Sample) (Sample, error) {
	p, err := s.PolicyFor(h)
	if err != nil {
		return sample, err
	}
	out := Sample{Adapter: sample.Adapter, TakenAt: sample.TakenAt, Groups: map[string]Group{}, Transient: map[string]string{}}
	for name, g := range sample.Groups {
		values := map[string]string{}
		for k, v := range g.Values {
			values[p.Redact(k).Text] = p.Redact(v).Text
		}
		out.Groups[name] = Group{Complete: g.Complete, Values: values, Reason: p.Redact(g.Reason).Text}
	}
	for k, v := range sample.Transient {
		out.Transient[p.Redact(k).Text] = p.Redact(v).Text
	}
	return out, nil
}
