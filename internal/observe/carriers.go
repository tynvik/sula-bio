package observe

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/probe"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
)

type hostObserver struct{}

func (hostObserver) ID() string { return "host@1" }
func (a hostObserver) Sample(ctx context.Context, env SubjectEnv) (Sample, error) {
	report := probe.Run(ctx)
	sample := Sample{Adapter: a.ID(), TakenAt: env.instant(), Groups: map[string]Group{}, Transient: map[string]string{}}
	complete := ctx.Err() == nil
	sample.Groups["identity"] = Group{Complete: complete, Values: map[string]string{
		"host.os": report.Identity.OS + " " + report.Identity.OSVersion, "host.arch": report.Identity.Arch,
		"host.kernel": report.Identity.Kernel, "host.hostname": report.Identity.Hostname,
	}}
	network := map[string]string{}
	for _, iface := range report.Network.Interfaces {
		network["network."+iface.Name] = "up"
	}
	sample.Groups["network"] = Group{Complete: complete, Values: network}
	sample.Transient["host.uptime"] = strconv.FormatInt(report.Identity.UptimeSeconds, 10)
	if tailscale := report.Network.Tailscale; tailscale != nil {
		sample.Transient["tailscale.ips"] = strings.Join(tailscale.IPs, ",")
	}
	storage := map[string]string{}
	for _, mount := range report.Storage {
		id := fmt.Sprintf("%x", sha256.Sum256([]byte(mount.Filesystem)))[:16]
		storage["host.mount."+id+".fstype"] = mount.Filesystem
		storage["host.mount."+id+".free_bucket"] = freeBucket(mount.AvailBytes, mount.TotalBytes)
	}
	storageGroup := Group{Complete: complete && len(report.Storage) > 0, Values: storage}
	if !storageGroup.Complete {
		storageGroup.Reason = "degraded"
	}
	sample.Groups["storage"] = storageGroup
	listeners := map[string]string{}
	for _, listener := range report.Services.Listeners {
		_, port, _ := strings.Cut(listener.Address, ":")
		if index := strings.LastIndex(port, ":"); index >= 0 {
			port = port[index+1:]
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			continue
		}
		if n < 1024 {
			listeners["host.listen."+port] = listener.Process
		}
		if n >= 32768 {
			sample.Transient["host.listen."+port] = listener.Process
		}
	}
	listenersGroup := Group{Complete: complete && len(report.Warnings) == 0, Values: listeners}
	if !listenersGroup.Complete {
		listenersGroup.Reason = "degraded"
	}
	sample.Groups["listeners"] = listenersGroup
	versions := map[string]string{}
	for _, tool := range report.Toolchain {
		if !slices.Contains([]string{"go", "git", "python3", "node", "rustc", "docker"}, tool) {
			continue
		}
		out, err := env.run(ctx, safeexec.Request{Op: safeexec.OpToolVersion, Args: []string{tool}, Timeout: 200 * time.Millisecond})
		if err != nil {
			complete = false
			continue
		}
		text := string(out.Stdout)
		if version := versionPrefix(text); version != "" {
			versions["host.tool."+tool] = version
		}
	}
	toolchainGroup := Group{Complete: complete, Values: versions}
	if !toolchainGroup.Complete {
		toolchainGroup.Reason = "degraded"
	}
	sample.Groups["toolchain"] = toolchainGroup
	return sample, nil
}
func versionPrefix(value string) string {
	for i, r := range value {
		if r < '0' || r > '9' {
			continue
		}
		dot := strings.IndexByte(value[i:], '.')
		if dot < 0 {
			continue
		}
		j := i + dot + 1
		for j < len(value) && value[j] >= '0' && value[j] <= '9' {
			j++
		}
		if j > i+dot+1 {
			return value[i:j]
		}
	}
	return ""
}

type proxyObserver struct{}

func (proxyObserver) ID() string { return "proxy@1" }
func (a proxyObserver) Sample(_ context.Context, e SubjectEnv) (Sample, error) {
	values := map[string]string{}
	for key, value := range e.Entity.Attributes {
		values["proxy.attr."+key] = value
	}
	return Sample{Adapter: a.ID(), TakenAt: e.instant(), Groups: map[string]Group{"attributes": {Complete: true, Values: values}}}, nil
}

type volumeObserver struct{}

func (volumeObserver) ID() string { return "volume@1" }
func (a volumeObserver) Sample(_ context.Context, env SubjectEnv) (Sample, error) {
	sample := Sample{Adapter: a.ID(), TakenAt: env.instant(), Groups: map[string]Group{}, Transient: map[string]string{}}
	root, err := openSubject(env.SubjectDir)
	if err != nil {
		sample.Groups["volume_id"] = Group{Reason: "offline"}
		sample.Groups["volume_space"] = Group{Reason: "offline"}
		return sample, nil
	}
	defer root.Close()
	caps, err := store.InspectCaps(root)
	if err != nil {
		return sample, err
	}
	dir, err := root.Open(".")
	if err != nil {
		return sample, err
	}
	defer dir.Close()
	total, free, degraded, err := volumeSpace(dir, env.SubjectDir)
	if err != nil {
		return sample, err
	}
	if degraded {
		sample.Groups["volume_id"] = Group{Complete: true, Values: map[string]string{
			"volume.uuid": env.Entity.AttachedTo.VolumeUUID, "volume.fstype": caps.FSType,
			"volume.readonly": strconv.FormatBool(caps.ReadOnly),
		}}
		sample.Groups["volume_space"] = Group{Complete: false, Reason: "degraded", Values: map[string]string{"volume.free_bucket": "unknown"}}
		sample.Transient["volume.mountpoint"] = env.SubjectDir
		return sample, nil
	}
	sample.Groups["volume_id"] = Group{Complete: true, Values: map[string]string{
		"volume.uuid": env.Entity.AttachedTo.VolumeUUID, "volume.fstype": caps.FSType,
		"volume.capacity_bytes": strconv.FormatUint(total, 10), "volume.readonly": strconv.FormatBool(caps.ReadOnly),
	}}
	sample.Groups["volume_space"] = Group{Complete: true, Values: map[string]string{"volume.free_bucket": freeBucket(free, total)}}
	sample.Transient["volume.mountpoint"] = env.SubjectDir
	return sample, nil
}

func freeBucket(free, total uint64) string {
	if total == 0 {
		return "unknown"
	}
	percent := 100 * float64(free) / float64(total)
	if percent < 5 {
		return "critical"
	}
	return strconv.Itoa(int(percent)/10*10) + "%"
}

type treeObserver struct{}

func (treeObserver) ID() string { return "tree@1" }

var manifestNames = []string{"Cargo.toml", "Dockerfile", "Makefile", "README.md", "go.mod", "package.json", "pyproject.toml"}

func openSubject(path string) (*os.Root, error) {
	home, _ := os.UserHomeDir()
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(path) || containsPrivatePath(cleaned, home) {
		return nil, fmt.Errorf("subject unavailable")
	}
	return store.OpenDirPinned(cleaned)
}
func containsPrivatePath(path, home string) bool {
	for component := range strings.SplitSeq(path, "/") {
		if strings.HasSuffix(component, ".photoslibrary") || strings.HasPrefix(component, ".") && strings.HasSuffix(component, "_history") {
			return true
		}
	}
	for _, relative := range []string{".ssh", ".gnupg", ".aws", ".kube", ".config/gcloud", ".config/gh", ".netrc", "Library/Keychains", "Library/Messages", "Library/Mail", "Library/Mobile Documents", "Pictures"} {
		private := filepath.Join(home, relative)
		if path == private || strings.HasPrefix(path, private+"/") {
			return true
		}
	}
	return false
}

func (a treeObserver) Sample(ctx context.Context, env SubjectEnv) (Sample, error) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	sample := Sample{Adapter: a.ID(), TakenAt: env.instant(), Groups: map[string]Group{}}
	root, err := openSubject(env.SubjectDir)
	if err != nil {
		sample.Groups["tree_top"], sample.Groups["manifests"] = Group{Reason: "offline"}, Group{Reason: "offline"}
		return sample, nil
	}
	defer root.Close()
	base, err := root.Stat(".")
	if err != nil {
		return sample, err
	}
	device, hasDev := store.FileDev(base)
	maxDepth := 6
	if env.Entity.EntityKind == "volume" {
		maxDepth = 2
	}
	top := []string{}
	fileCount := 0
	count := 0
	reason := ""
	var walk func(dirRoot *os.Root, rel string, depth int)
	walk = func(dirRoot *os.Root, rel string, depth int) {
		if reason != "" {
			return
		}
		dir, err := dirRoot.Open(".")
		if err != nil {
			reason = "directory-read"
			return
		}
		defer dir.Close()
		var subdirs []string
		for reason == "" {
			children, err := dir.ReadDir(256)
			if err != nil && err != io.EOF {
				reason = "directory-read"
				break
			}
			count += len(children)
			if count > 20_000 || ctx.Err() != nil {
				reason = "tree-budget"
				break
			}
			for _, child := range children {
				name := child.Name()
				if name == ".git" || name == ".sula-bio" || store.ClassifyEntryName(name) != store.EntryNormal || containsPrivatePath(filepath.Join(env.SubjectDir, rel, name), "") {
					continue
				}
				info, err := dirRoot.Lstat(name)
				if err != nil {
					if os.IsNotExist(err) {
						continue
					}
					reason = "concurrent-mutation"
					break
				}
				if !info.Mode().IsRegular() && !info.Mode().IsDir() {
					continue
				}
				// Only check st_dev on directories to detect submount crossings.
				// On Linux overlayfs, regular files legitimately report lower_dev/upper_dev
				// distinct from the directory's overlay_dev.
				if info.IsDir() {
					if d, ok := store.FileDev(info); hasDev && ok && d != device {
						continue
					}
				}
				if depth == 1 {
					top = append(top, name+" "+info.Mode().Type().String())
				}
				if info.Mode().IsRegular() {
					fileCount++
				} else if info.IsDir() && depth < maxDepth {
					subdirs = append(subdirs, name)
				}
			}
			if err == io.EOF {
				break
			}
		}
		for _, subName := range subdirs {
			if reason != "" {
				break
			}
			before, err := dirRoot.Lstat(subName)
			if err != nil || !before.IsDir() {
				continue
			}
			if d, ok := store.FileDev(before); hasDev && ok && d != device {
				continue
			}
			subRoot, err := dirRoot.OpenRoot(subName)
			if err != nil {
				continue
			}
			after, err := subRoot.Stat(".")
			afterDev, afterOK := store.FileDev(after)
			if err == nil && os.SameFile(before, after) && (!hasDev || !afterOK || afterDev == device) {
				walk(subRoot, filepath.Join(rel, subName), depth+1)
			}
			subRoot.Close()
		}
	}
	walk(root, "", 1)
	slices.Sort(top)
	v := map[string]string{"tree.top_sha256": fmt.Sprintf("%x", sha256.Sum256(bio.FrameTupleV3(top...)))}
	bucket := 1
	for fileCount >= bucket*10 {
		bucket *= 10
	}
	if fileCount == 0 {
		bucket = 0
	}
	v["tree.file_bucket"] = strconv.Itoa(bucket)
	sample.Groups["tree_top"] = Group{Complete: reason == "", Reason: reason, Values: v}
	manifests, _, why := sampleManifests(ctx, root, env)
	sample.Groups["manifests"] = Group{Complete: why == "", Values: manifests, Reason: why}
	return sample, nil
}

func sampleManifests(ctx context.Context, root *os.Root, env SubjectEnv) (map[string]string, []TraceItem, string) {
	values := map[string]string{}
	var traces []TraceItem
	reason := ""
	var total int
	caps, _ := store.InspectCaps(root)
	if _, err := root.Stat("."); err != nil {
		return values, nil, "directory-read"
	}
	for _, name := range manifestNames {
		if ctx.Err() != nil {
			return values, traces, "tree-budget"
		}
		st, err := root.Lstat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			reason = "manifest-read"
			continue
		}
		if !st.Mode().IsRegular() {
			continue
		}
		limit := min(4<<20, (16<<20)-total)
		if st.Size() > int64(limit) {
			reason = "manifest-budget"
			continue
		}
		raw, err := store.CopyOnRead(root, name, int64(limit))
		if err != nil {
			reason = "concurrent-mutation"
			continue
		}
		end, err := root.Lstat(name)
		if err != nil || !os.SameFile(st, end) || st.ModTime() != end.ModTime() || st.Size() != end.Size() {
			reason = "concurrent-mutation"
			continue
		}
		total += len(raw)
		hash := fmt.Sprintf("%x", sha256.Sum256(raw))
		values["manifests."+name] = hash
		t := st.ModTime().UTC().Truncate(time.Minute)
		precision := "minute"
		if caps.LocalTimeMtime {
			t = t.Truncate(24 * time.Hour)
			precision = "day"
		}
		traces = append(traces, TraceItem{
			SourceKey: "tree:manifest:" + name + ":" + hash, Kind: "fact", Topic: "architecture", Title: "Manifest " + name,
			Body: name + " SHA-256 " + hash, Event: bio.EventTime{Time: t.Format(time.RFC3339), Precision: precision, Basis: "file-mtime"},
			Evidence: []string{"file-sha256:" + hash}, Tags: []string{"manifest"},
		})
	}
	return values, traces, reason
}

func (a treeObserver) Page(ctx context.Context, env SubjectEnv, cur Cursor, maxItems int) (TraceBatch, error) {
	root, err := openSubject(env.SubjectDir)
	if err != nil {
		return TraceBatch{Next: cur, Done: true, SkippedReason: "offline"}, nil
	}
	defer root.Close()
	_, rows, why := sampleManifests(ctx, root, env)
	if why != "" {
		return TraceBatch{Next: cur, Done: true, SkippedReason: why}, nil
	}
	offset := cur.TagOffset
	if offset < 0 || offset > len(rows) {
		offset = 0
	}
	end := min(offset+maxItems, len(rows))
	cur.TagOffset = end
	cur.Completed = end == len(rows)
	return TraceBatch{Items: rows[offset:end], Next: cur, Done: cur.Completed}, nil
}

type gitObserver struct{}

func (gitObserver) ID() string { return "git@1" }
func (a gitObserver) Sample(ctx context.Context, env SubjectEnv) (Sample, error) {
	sample := Sample{Adapter: a.ID(), TakenAt: env.instant(), Groups: map[string]Group{}, Transient: map[string]string{}}
	validated, err := openSubject(env.SubjectDir)
	if err != nil {
		sample.Groups["git_refs"] = Group{Reason: "offline"}
		return sample, nil
	}
	validated.Close()
	branch, head, err := safeexec.ReadHead(env.SubjectDir)
	if err != nil {
		sample.Groups["git_refs"] = Group{Reason: "metadata-unavailable"}
		return sample, nil
	}
	sample.Groups["git_refs"] = Group{Complete: true, Values: map[string]string{"git.branch": branch, "git.head": head}}
	if tags, complete, err := safeexec.ReadTagRefs(env.SubjectDir); err != nil {
		sample.Groups["git_tags"] = Group{Reason: "metadata-unavailable"}
	} else {
		lines := make([]string, 0, len(tags))
		for name, oid := range tags {
			lines = append(lines, name+" "+oid)
		}
		slices.Sort(lines)
		reason := ""
		if !complete {
			reason = "unsupported-ref-store"
		}
		sample.Groups["git_tags"] = Group{Complete: complete, Reason: reason, Values: map[string]string{
			"git.tags_sha256": fmt.Sprintf("%x", sha256.Sum256(bio.FrameTupleV3(lines...)))}}
	}
	if env.Entity.Policy.TrustedGit {
		out, err := env.run(ctx, safeexec.Request{Op: safeexec.OpGitStatusPorcelain, WorkDir: env.SubjectDir})
		if err == nil {
			sample.Transient["git.dirty"] = strconv.FormatBool(len(out.Stdout) > 0)
			total := 0
			for line := range strings.SplitSeq(string(out.Stdout), "\n") {
				if strings.HasPrefix(line, "?? ") {
					total++
				}
			}
			sample.Transient["git.untracked_count"] = strconv.Itoa(total)
		}
	}
	return sample, nil
}

func (a gitObserver) Page(ctx context.Context, env SubjectEnv, cur Cursor, maxItems int) (TraceBatch, error) {
	if !env.Entity.Policy.TrustedGit {
		return TraceBatch{Next: cur, Done: true, SkippedReason: "untrusted-git"}, nil
	}
	validated, err := openSubject(env.SubjectDir)
	if err != nil {
		return TraceBatch{Next: cur, Done: true, SkippedReason: "offline"}, nil
	}
	validated.Close()
	_, current, err := safeexec.ReadHead(env.SubjectDir)
	if err != nil || current == "" {
		return TraceBatch{Next: cur, Done: true, SkippedReason: "metadata-unavailable"}, nil
	}
	if cur.Phase == "tags" {
		return a.tagPage(ctx, env, cur, maxItems)
	}
	if cur.StartOID == "" {
		cur.StartOID, cur.NextOID = current, current
		if env.Entity.EntityKind == "git-branch" {
			// A branch entity owns only merge-base..HEAD on its base branch.
			base := env.Entity.Attributes["base_branch"]
			if base == "" {
				base = "main"
			}
			out, err := env.run(ctx, safeexec.Request{Op: safeexec.OpGitMergeBase, WorkDir: env.SubjectDir, Args: []string{current, base}})
			if err != nil {
				return TraceBatch{Next: Cursor{EntityID: cur.EntityID, Adapter: cur.Adapter, BudgetVer: cur.BudgetVer}, Done: true, SkippedReason: "merge-base-unavailable"}, nil
			}
			cur.StopOID = strings.TrimSpace(string(out.Stdout))
		}
	}
	if cur.NextOID == "" || cur.NextOID == cur.StopOID {
		cur.NextOID = ""
		if env.Entity.EntityKind == "git-branch" {
			cur.Completed = true
			return TraceBatch{Next: cur, Done: true}, nil
		}
		cur.Phase, cur.TagOffset = "tags", 0
		return a.tagPage(ctx, env, cur, maxItems)
	}
	out, err := env.run(ctx, safeexec.Request{Op: safeexec.OpGitLogFirstParentPage, WorkDir: env.SubjectDir, Args: []string{cur.NextOID, strconv.Itoa(maxItems + 1)}, Timeout: 10 * time.Second})
	if err != nil {
		if out.Reason == "unsafe-git-config" || out.Reason == "safe-directory" || out.TimedOut {
			return TraceBatch{Next: cur, Done: true, SkippedReason: out.Reason}, nil
		}
		// The cursor points at history that no longer exists (force-push or gc).
		reset := Cursor{EntityID: cur.EntityID, Adapter: cur.Adapter, BudgetVer: cur.BudgetVer}
		return TraceBatch{Next: reset, Done: true, SkippedReason: "missing-oid"}, nil
	}
	var rows []TraceItem
	cur.NextOID = ""
	for line := range strings.SplitSeq(strings.TrimSuffix(string(out.Stdout), "\n"), "\n") {
		if line == "" {
			continue
		}
		columns := strings.SplitN(line, "\x00", 4)
		if len(columns) != 4 {
			return TraceBatch{Next: cur}, fmt.Errorf("invalid Git history record")
		}
		oid, parents, when, title := columns[0], columns[1], columns[2], columns[3]
		if oid == cur.StopOID {
			break
		}
		if len(rows) == maxItems {
			cur.NextOID = oid
			break
		}
		kind := "commit"
		if parents == "" {
			kind = "root"
		}
		if title == "" {
			title = "Git " + kind + " " + oid[:12]
		}
		rows = append(rows, TraceItem{SourceKey: "git:" + kind + ":" + oid, Kind: "event", Topic: "architecture",
			Title: bio.LimitUTF8(title, 160), Body: "Git " + kind + " " + oid, Event: bio.EventTime{Time: when, Precision: "second", Basis: "git-committer-date"},
			Evidence: []string{"git-commit:" + oid}, Tags: []string{"git"},
		})
	}
	if cur.NextOID == "" {
		if env.Entity.EntityKind == "git-branch" {
			cur.Completed = true
			return TraceBatch{Items: rows, Next: cur, Done: true}, nil
		}
		cur.Phase, cur.TagOffset = "tags", 0
	}
	return TraceBatch{Items: rows, Next: cur}, nil
}

func (a gitObserver) tagPage(ctx context.Context, env SubjectEnv, cur Cursor, maxItems int) (TraceBatch, error) {
	out, err := env.run(ctx, safeexec.Request{Op: safeexec.OpGitForEachRefTags, WorkDir: env.SubjectDir, Timeout: 10 * time.Second})
	if err != nil {
		cur.Completed = true
		return TraceBatch{Next: cur, Done: true, SkippedReason: "tags:" + out.Reason}, nil
	}
	var rows []TraceItem
	for line := range strings.SplitSeq(strings.TrimSuffix(string(out.Stdout), "\n"), "\n") {
		cols := strings.Split(line, "\x00")
		if len(cols) != 5 {
			continue
		}
		name, ok := strings.CutPrefix(cols[0], "refs/tags/")
		if !ok || name == "" || len(name) > 200 || strings.ContainsAny(name, "\n\r\x00 ") {
			continue
		}
		objType, oid, peeled, tagged := cols[1], cols[2], cols[3], cols[4]
		if objType == "tag" && tagged != "" {
			target := peeled
			if target == "" {
				target = oid
			}
			rows = append(rows, TraceItem{SourceKey: "git:tag:" + name + "@" + oid, Kind: "event", Topic: "release",
				Title: bio.LimitUTF8("Annotated tag "+name+" created", 160), Body: "Annotated tag " + name + " points to " + target + ".",
				Event:    bio.EventTime{Time: tagged, Precision: "second", Basis: "git-tagger-date"},
				Evidence: []string{"git-tag:" + name + "@" + oid}, Tags: []string{"git", "tag"}})
			continue
		}
		rows = append(rows, TraceItem{SourceKey: "git:tag-ref:" + name + "@" + oid, Kind: "fact", Topic: "release",
			Title: bio.LimitUTF8("Lightweight tag "+name, 160), Body: "Lightweight tag " + name + " points to " + oid + "; its creation time is unknown.",
			Event:    bio.EventTime{Precision: "unknown", Basis: "unknown"},
			Evidence: []string{"git-tag:" + name + "@" + oid}, Tags: []string{"git", "tag"}})
	}
	slices.SortFunc(rows, func(a, b TraceItem) int { return strings.Compare(a.SourceKey, b.SourceKey) })
	offset := min(max(cur.TagOffset, 0), len(rows))
	end := min(offset+maxItems, len(rows))
	cur.TagOffset = end
	cur.Completed = end == len(rows)
	return TraceBatch{Items: rows[offset:end], Next: cur, Done: cur.Completed}, nil
}

// Page emits one mount-system trace from the existence of well-known
// filesystem marker directories; their contents are never opened.
func (a volumeObserver) Page(_ context.Context, env SubjectEnv, cur Cursor, _ int) (TraceBatch, error) {
	root, err := openSubject(env.SubjectDir)
	if err != nil {
		return TraceBatch{Next: cur, Done: true, SkippedReason: "offline"}, nil
	}
	defer root.Close()
	var present []string
	for _, marker := range []string{".Spotlight-V100", ".fseventsd", "System Volume Information", "lost+found"} {
		if st, err := root.Lstat(marker); err == nil && st.IsDir() {
			present = append(present, marker)
		}
	}
	cur.Completed = true
	if len(present) == 0 {
		return TraceBatch{Next: cur, Done: true}, nil
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(bio.FrameTupleV3(present...)))
	item := TraceItem{SourceKey: "volume:markers:" + sum, Kind: "fact", Topic: "operations", Title: "Volume carries filesystem markers",
		Body:  "Marker directories present: " + strings.Join(present, ", ") + ".",
		Event: bio.EventTime{Precision: "unknown", Basis: "unknown"}, Evidence: []string{"ext:volume-markers:" + sum[:16]}, Tags: []string{"volume"}}
	return TraceBatch{Items: []TraceItem{item}, Next: cur, Done: true}, nil
}
