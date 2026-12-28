package bio

import (
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/store"
)

// slotAttrSynonyms maps bilingual (EN/ZH) general-purpose infrastructure attribute aliases
// to canonical slot attribute names. Domain-specific synonyms belong in per-ledger amend.alias.
var slotAttrSynonyms = map[string]string{
	// 1. version
	"version": "version", "ver": "version", "release": "version", "rel": "version", "rev": "version", "版本": "version", "版本号": "version", "发布": "version",
	// 2. proxy
	"proxy": "proxy", "proxies": "proxy", "代理": "proxy",
	// 3. port
	"port": "port", "ports": "port", "端口": "port", "端口号": "port",
	// 4. model
	"model": "model", "models": "model", "llm": "model", "模型": "model",
	// 5. config
	"config": "config", "cfg": "config", "conf": "config", "settings": "config", "setting": "config", "prefs": "config", "配置": "config", "设置": "config",
	// 7. endpoint/host/url
	"host": "endpoint", "hostname": "endpoint", "url": "endpoint", "uri": "endpoint", "endpoint": "endpoint", "addr": "endpoint", "address": "endpoint", "地址": "endpoint", "域名": "endpoint",
	// 8. owner
	"owner": "owner", "maintainer": "owner", "lead": "owner", "负责人": "owner", "维护者": "owner",
	// 9. database
	"db": "db", "database": "db", "datastore": "db", "rdbms": "db", "数据库": "db",
	// 10. engine
	"engine": "engine", "backend": "engine", "driver": "engine", "引擎": "engine", "后端": "engine",
	// 11. queue
	"queue": "queue", "broker": "queue", "mq": "queue", "队列": "queue", "消息队列": "queue",
	// 12. cache
	"cache": "cache", "caching": "cache", "缓存": "cache",
	// 13. auth
	"auth": "auth", "authentication": "auth", "oauth": "auth", "sso": "auth", "认证": "auth", "鉴权": "auth",
	// 14. region
	"region": "region", "zone": "region", "dc": "region", "datacenter": "region", "区域": "region", "机房": "region",
	// 15. env
	"env": "env", "environment": "env", "stage": "env", "环境": "env",
	// 16. runtime
	"runtime": "runtime", "sdk": "runtime", "toolchain": "runtime", "运行时": "runtime",
	// 17. branch
	"branch": "branch", "gitbranch": "branch", "分支": "branch",
	// 18. status
	"status": "status", "state": "status", "phase": "status", "状态": "status", "阶段": "status",
	// 19. budget/cost
	"budget": "budget", "cost": "budget", "price": "budget", "pricing": "budget", "预算": "budget", "费用": "budget", "价格": "budget",
	// 20. timeout/ttl
	"timeout": "timeout", "ttl": "timeout", "expiry": "timeout", "超时": "timeout", "过期时间": "timeout",
	// 21. limit/quota
	"limit": "limit", "quota": "limit", "cap": "limit", "ceiling": "limit", "限额": "limit", "上限": "limit",
	// 22. schedule
	"schedule": "schedule", "cron": "schedule", "interval": "schedule", "cadence": "schedule", "定时": "schedule", "周期": "schedule",
	// 23. path/dir
	"path": "path", "dir": "path", "directory": "path", "folder": "path", "location": "path", "路径": "path", "目录": "path",
	// 24. storage
	"storage": "storage", "disk": "storage", "volume": "storage", "bucket": "storage", "存储": "storage", "磁盘": "storage",
	// 25. network
	"network": "network", "net": "network", "vpn": "network", "dns": "network", "网络": "network",
	// 26. deploy
	"deploy": "deploy", "deployment": "deploy", "rollout": "deploy", "部署": "deploy", "上线": "deploy",
	// 27. ci
	"ci": "ci", "pipeline": "ci", "workflow": "ci", "构建": "ci", "流水线": "ci",
	// 28. test
	"test": "test", "testing": "test", "qa": "test", "测试": "test",
	// 29. log
	"log": "log", "logging": "log", "logs": "log", "日志": "log",
	// 30. monitor
	"metric": "monitor", "metrics": "monitor", "telemetry": "monitor", "monitor": "monitor", "monitoring": "monitor", "监控": "monitor", "指标": "monitor",
	// 31. alert
	"alert": "alert", "alerting": "alert", "alarm": "alert", "告警": "alert",
	// 32. backup
	"backup": "backup", "snapshot": "backup", "restore": "backup", "备份": "backup", "快照": "backup",
	// 33. tls
	"cert": "tls", "certificate": "tls", "tls": "tls", "ssl": "tls", "证书": "tls",
	// 34. vault
	"secret": "vault", "vault": "vault", "kms": "vault", "keychain": "vault", "密钥管理": "vault",
	// 35. os
	"os": "os", "distro": "os", "platform": "os", "system": "os", "系统": "os", "操作系统": "os",
	// 36. hardware
	"gpu": "hardware", "accelerator": "hardware", "chip": "hardware", "cpu": "hardware", "硬件": "hardware", "芯片": "hardware",
	// 37. editor
	"editor": "editor", "ide": "editor", "编辑器": "editor",
	// 38. theme
	"theme": "theme", "style": "theme", "ui": "theme", "外观": "theme", "主题": "theme",
	// 39. lang
	"lang": "lang", "language": "lang", "locale": "lang", "语言": "lang",
	// 40. timezone
	"timezone": "timezone", "tz": "timezone", "时区": "timezone",
	// 41. policy
	"policy": "policy", "rule": "policy", "guard": "policy", "策略": "policy", "规则": "policy",
	// 42. protocol
	"protocol": "protocol", "proto": "protocol", "wire": "protocol", "协议": "protocol",
}

var slotKeySplitRe = regexp.MustCompile(`[._\-/: ]+`)

func isSlotKeySep(r rune) bool {
	return r == '.' || r == '_' || r == '-' || r == '/' || r == ':' || r == ' '
}

// canonExactKey normalizes separators and case ONLY (without bilingual synonym
// collapsing), so distinct keys like "cert.expiry" vs "tls.timeout" or
// "workflow.deploy" vs "ci.deploy" remain distinct for strict due-review dismissal.
func canonExactKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	parts := strings.FieldsFunc(s, isSlotKeySep)
	out := parts[:0]
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, ".")
}

// slotKeyOf returns the FoldRev=2 effective slot key for an entry:
//  1. Explicit trusted amend.KeyByTarget override wins.
//  2. Historical key_by=="canon" entries resolve back to their non-protected key_given
//     so concept.alias.* decoupling and R5 never leave historical writes stranded.
//  3. Otherwise returns e.SubjectKey.
func slotKeyOf(e EntryV4, amend AmendOverlay) string {
	if amend.KeyByTarget != nil {
		if ak := strings.TrimSpace(amend.KeyByTarget[e.ID]); ak != "" && !isProtectedSlotKey(ak) {
			return ak
		}
	}
	if e.KeyBy == "canon" && e.KeyGiven != "" {
		g := strings.TrimSpace(e.KeyGiven)
		n := NormalizeSlotKey(g)
		if n != "" && subjectPattern.MatchString(n) && !isProtectedSlotKey(g) && !isProtectedSlotKey(n) {
			if subjectPattern.MatchString(g) {
				return g
			}
			return n
		}
	}
	return e.SubjectKey
}

// EffectiveSubjectKey returns the entry's active subject_key under FoldRev=2.
func EffectiveSubjectKey(e EntryV4, amend AmendOverlay) string {
	return slotKeyOf(e, amend)
}

// GivenSubjectKey returns the entry's un-synonymized given key (preferring an
// explicit amend key remap, then KeyGiven, then SubjectKey).
func GivenSubjectKey(e EntryV4, amend AmendOverlay) string {
	if amend.KeyByTarget != nil {
		if ak, ok := amend.KeyByTarget[e.ID]; ok && strings.TrimSpace(ak) != "" {
			return strings.TrimSpace(ak)
		}
	}
	if strings.TrimSpace(e.KeyGiven) != "" {
		return strings.TrimSpace(e.KeyGiven)
	}
	return e.SubjectKey
}

// NormalizeSlotKey normalizes a raw subject_key by lowercasing, splitting on
// `[._\-/: ]`, and mapping each token through the bilingual attribute synonym table.
func NormalizeSlotKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	parts := strings.FieldsFunc(s, isSlotKeySep)
	out := parts[:0]
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if canon, ok := slotAttrSynonyms[p]; ok {
			p = canon
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, ".")
}

// KeyDSU implements a deterministic Union-Find over slot keys merging ONLY
// slotAttrSynonyms (via NormalizeSlotKey) and explicit amend.alias groups.
// concept.alias.* and KeyGiven<->SubjectKey bridging are strictly excluded (FoldRev=2, R5).
type KeyDSU struct {
	parent map[string]string
	canon  map[string]string // root -> preferred canonical key
}

func NewKeyDSU() *KeyDSU {
	return &KeyDSU{
		parent: make(map[string]string),
		canon:  make(map[string]string),
	}
}

func (d *KeyDSU) add(k string) string {
	if k == "" {
		return ""
	}
	if _, ok := d.parent[k]; !ok {
		d.parent[k] = k
		d.canon[k] = k
	}
	return k
}

func (d *KeyDSU) findRaw(k string) string {
	if _, ok := d.parent[k]; !ok {
		return k
	}
	root := k
	for d.parent[root] != root {
		root = d.parent[root]
	}
	for d.parent[k] != root {
		next := d.parent[k]
		d.parent[k] = root
		k = next
	}
	return root
}

// findReadOnly traverses parent pointers without mutating d.parent so
// Canonical is 100% race-free when a SlotIndex is shared across goroutines.
func (d *KeyDSU) findReadOnly(k string) string {
	if _, ok := d.parent[k]; !ok {
		return k
	}
	root := k
	for p, ok := d.parent[root]; ok && p != root; p, ok = d.parent[root] {
		root = p
	}
	return root
}

// Freeze flattens all parent pointers to their roots so subsequent read-only
// Canonical lookups are O(1) without mutating internal maps.
func (d *KeyDSU) Freeze() {
	if d == nil {
		return
	}
	for k := range d.parent {
		d.parent[k] = d.findRaw(k)
	}
}

// Union merges two keys into the same equivalence class.
func (d *KeyDSU) Union(a, b string) {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return
	}
	d.add(a)
	d.add(b)
	ra, rb := d.findRaw(a), d.findRaw(b)
	if ra == rb {
		return
	}
	// Deterministic root & canonical preference: prefer shorter ASCII normalized key, then lexicographical.
	if preferCanonKey(d.canon[rb], d.canon[ra]) {
		ra, rb = rb, ra
	}
	d.parent[rb] = ra
}

func preferCanonKey(a, b string) bool {
	if a == b {
		return false
	}
	aNorm := a == NormalizeSlotKey(a)
	bNorm := b == NormalizeSlotKey(b)
	if aNorm != bNorm {
		return aNorm
	}
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

// Canonical returns the canonical slot key for raw (preserving equivalence classes).
// Pure read-only (never mutates internal maps), safe for concurrent readers on shared SlotIndex.
func (d *KeyDSU) Canonical(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if d == nil {
		return NormalizeSlotKey(raw)
	}
	if _, ok := d.parent[raw]; ok {
		return d.canon[d.findReadOnly(raw)]
	}
	norm := NormalizeSlotKey(raw)
	if norm != "" {
		if _, ok := d.parent[norm]; ok {
			return d.canon[d.findReadOnly(norm)]
		}
	}
	return norm
}

// BuildKeyDSU constructs the FoldRev=2 slot equivalence DSU from entries and
// AmendOverlay. Only two edge classes exist: NormalizeSlotKey (slotAttrSynonyms)
// and explicit amend.AliasGroups. Single-entry KeyGiven<->SubjectKey bridging
// and concept.alias.* edges are strictly forbidden (R5, SB-3).
func BuildKeyDSU(entries []EntryV4, amend AmendOverlay) *KeyDSU {
	dsu := NewKeyDSU()
	// 1. Register all explicit and amended subject keys via slotKeyOf and link each to its normalized form.
	for _, e := range entries {
		if e.Erased || e.Kind == "amend" {
			continue
		}
		if k := slotKeyOf(e, amend); k != "" {
			dsu.Union(k, NormalizeSlotKey(k))
		}
		// Forbidden: Union(e.KeyGiven, k) — a single record cannot prove global slot equivalence (R5).
	}
	// 2. Merge explicit amend.alias groups (P1-13 / R6: skip any group touching a protected key).
	for _, grp := range amend.AliasGroups {
		if len(grp) < 2 {
			continue
		}
		hasProtected := false
		for _, g := range grp {
			if isProtectedSlotKey(g) || isProtectedSlotKey(NormalizeSlotKey(g)) {
				hasProtected = true
				break
			}
		}
		if hasProtected {
			continue
		}
		base := grp[0]
		dsu.Union(base, NormalizeSlotKey(base))
		for _, other := range grp[1:] {
			dsu.Union(base, other)
			dsu.Union(base, NormalizeSlotKey(other))
		}
	}
	dsu.Freeze()
	return dsu
}

// --- A2: Drain-style declarative template value masking & transition phrases ---

var (
	reMaskDate    = regexp.MustCompile(`\b\d{4}-\d{2}(?:-\d{2})?\b`)
	reMaskVersion = regexp.MustCompile(`\bv?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9._-]+)?\b`)
	reMaskNumUnit = regexp.MustCompile(`(?i)\b\d+(?:\.\d+)?(?:\s*(?:ms|sec|min|hr|gb|mb|kb|tb|mib|gib|hz|ghz|px|rps|qps|%|s|h|k|m))\b`)
	reMaskHexHash = regexp.MustCompile(`\b[0-9a-f]{7,40}\b`)
	reMaskQuote   = regexp.MustCompile("(?:\"[^\"\\n]{1,64}\"|「[^」\\n]{1,64}」|`[^`\\n]{1,64}`)")
	reMaskBareNum = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)

	// Assignment RHS patterns (EN + ZH). Allow internal dots (v4.0.0, 127.0.0.1, example.com); trailing punctuation trimmed in addVal.
	// Note: keep [A-Z] case-sensitive via (?-i:...) so "v4.0.0 today" captures "v4.0.0" while "Postgres 17" / "Claude Opus" stays intact.
	// Bare "is"/"are" are intentionally excluded to avoid false extractions on ordinary prose ("The cache is warm today").
	reAssignEN     = regexp.MustCompile(`(?i)(?:=|:=|:|\buses?\b|\busing\b|\bset\s+to\b|\bswitched\s+to\b|\bmigrated\s+to\b|\bupgraded\s+to\b|\bchanged\s+to\b|\bnow\s+uses?\b|->|→)\s*([^\s,;!?()\[\]{}]+(?:\s+(?:v?\d+(?:\.\d+)*|(?-i:[A-Z][A-Za-z0-9._-]+)))?)`)
	reAssignZH     = regexp.MustCompile(`(?:：|:|=|:=|是|为|改为|换成|迁至|迁移到|升至|升级到|降级为|降回|切换为|切换到|改用|使用|采用|->|→)\s*([^\s,;，。；！？()（）\[\]【】]+)`)
	reNamedVersion = regexp.MustCompile(`(?i)\b([A-Za-z][A-Za-z0-9_-]{1,24})\s+(v?\d+(?:\.\d+)*)\b`)

	// Strong transition phrases: "from A to B", "replaced A with B", "从 A 换成/迁至/迁移到/升至 B", etc.
	reTransFromToEN   = regexp.MustCompile(`(?i)\bfrom\s+([A-Za-z0-9._-]+(?:\s+\d+(?:\.\d+)*)?)\s+to\s+([A-Za-z0-9._-]+(?:\s+\d+(?:\.\d+)*)?)`)
	reTransReplaceEN  = regexp.MustCompile(`(?i)\breplac(?:ed|ing)\s+([A-Za-z0-9._-]+(?:\s+\d+(?:\.\d+)*)?)\s+with\s+([A-Za-z0-9._-]+(?:\s+\d+(?:\.\d+)*)?)`)
	reTransZH         = regexp.MustCompile(`从\s*([^\s,.;，。；]{1,32})\s*(?:换成|改为|改用|迁至|迁移到|升至|升级到|切换到|切换为|变为|降回)\s*([^\s,.;，。；]{1,32})`)
	reTransSupersedeZ = regexp.MustCompile(`(?:取代|替代|弃用|不再使用)\s*([^\s,.;，。；()（）]{1,32})`)
	reTransNoLongerEN = regexp.MustCompile(`(?i)(?:no\s+longer\s+(?:uses?|using)|deprecated|replaced)\s+([A-Za-z0-9._-]+(?:\s+\d+(?:\.\d+)*)?)`)

	// ValidFrom extraction from declarative prose ("自 2026-03 起", "since 2026-03-01", "effective 2026-03").
	reValidFrom = regexp.MustCompile(`(?i)(?:自\s*(\d{4}-\d{2}(?:-\d{2})?)\s*起|(?:since|effective|from|as\s+of)\s+(\d{4}-\d{2}(?:-\d{2})?))`)

	// Environment & host qualifier tokens strictly preserved to avoid false cross-env folding.
	envQualifierWords = map[string]bool{
		"prod": true, "production": true, "staging": true, "stage": true,
		"dev": true, "development": true, "canary": true, "sandbox": true,
		"qa": true, "uat": true, "local": true, "preview": true,
		"生产": true, "生产环境": true, "预发": true, "测试环境": true, "开发环境": true, "本地": true,
	}
	reHostQualifier = regexp.MustCompile(`(?i)\b(?:host|node|server|cluster|box|region|env)(?:[-_][a-z0-9]+|[0-9]+[a-z0-9]*)\b`)
)

// DeclarativeTemplate captures the Drain-masked template and extracted values
// of a state entry's declaration line.
type DeclarativeTemplate struct {
	RawLine     string
	Tokens      []string // normalized template tokens (CJK bigrams + lowercase ASCII, excluding <VAL>)
	Fingerprint uint64   // FNV-64a / SHA256-64 of sorted template tokens
	Values      []string // extracted masked values
	PrimaryVal  string   // main asserted value
	OldVal      string   // optional explicitly superseded old value from transition phrase
	HasAssign   bool     // whether an explicit assignment/transition operator was detected
	Qualifiers  []string // environment / host modifiers that must match to fold
	HighAnchors []string // content anchors for slot clustering
}

func firstDeclarativeSentence(title, body string) string {
	src := strings.TrimSpace(title)
	firstBody := ""
	for line := range strings.SplitSeq(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "```") || strings.HasPrefix(t, "[inferred") {
			continue
		}
		firstBody = t
		break
	}
	if src == "" {
		src = firstBody
	} else if firstBody != "" {
		// Combine title + first body line with a space (never a synthetic ": ") if title has no explicit value/operator.
		if !reAssignEN.MatchString(src) && !reAssignZH.MatchString(src) && !reMaskVersion.MatchString(src) && !reMaskBareNum.MatchString(src) {
			src = src + " " + firstBody
		}
	}
	// Cut at sentence boundary.
	for _, sep := range []string{"。", "！", "？", "\n", "; ", "；"} {
		if idx := strings.Index(src, sep); idx > 0 {
			src = src[:idx]
		}
	}
	// Cap at 25 whitespace tokens (or 120 runes for CJK).
	fields := strings.Fields(src)
	if len(fields) > 25 {
		src = strings.Join(fields[:25], " ")
	}
	if utf8.RuneCountInString(src) > 120 {
		src = truncateRunes(src, 120)
	}
	return strings.TrimSpace(src)
}

// ExtractValidFromText extracts an explicit effective date ("自 2026-03 起" / "since 2026-03-01").
func ExtractValidFromText(text string) string {
	m := reValidFrom.FindStringSubmatch(text)
	if len(m) < 3 {
		return ""
	}
	if m[1] != "" {
		return m[1]
	}
	return m[2]
}

// ExtractDeclarativeTemplate parses and Drain-masks the first declarative sentence of a state claim.
func ExtractDeclarativeTemplate(title, body string) DeclarativeTemplate {
	line := firstDeclarativeSentence(title, body)
	if line == "" {
		return DeclarativeTemplate{}
	}
	tpl := DeclarativeTemplate{RawLine: line}

	// 1. Extract environment/host qualifiers BEFORE masking so staging vs prod never collide.
	lowLine := strings.ToLower(line)
	qualSet := map[string]bool{}
	for _, w := range slotKeySplitRe.Split(lowLine, -1) {
		if envQualifierWords[w] {
			qualSet[w] = true
		}
	}
	for q := range envQualifierWords {
		if containsNonASCII(q) && strings.Contains(line, q) {
			qualSet[q] = true
		}
	}
	for _, hm := range reHostQualifier.FindAllString(lowLine, -1) {
		qualSet[strings.ToLower(hm)] = true
	}
	tpl.Qualifiers = sortedSetKeys(qualSet)

	// 2. Detect strong transition phrases ("from A to B", "replaced A with B", "从 A 换成 B").
	if m := reTransFromToEN.FindStringSubmatch(line); len(m) == 3 {
		tpl.OldVal = strings.TrimSpace(m[1])
		tpl.PrimaryVal = strings.TrimSpace(m[2])
		tpl.HasAssign = true
	} else if m := reTransReplaceEN.FindStringSubmatch(line); len(m) == 3 {
		tpl.OldVal = strings.TrimSpace(m[1])
		tpl.PrimaryVal = strings.TrimSpace(m[2])
		tpl.HasAssign = true
	} else if m := reTransZH.FindStringSubmatch(line); len(m) == 3 {
		tpl.OldVal = strings.TrimSpace(m[1])
		tpl.PrimaryVal = strings.TrimSpace(m[2])
		tpl.HasAssign = true
	}
	if tpl.OldVal == "" {
		if m := reTransSupersedeZ.FindStringSubmatch(line); len(m) == 2 {
			tpl.OldVal = strings.TrimSpace(m[1])
			tpl.HasAssign = true
		} else if m := reTransNoLongerEN.FindStringSubmatch(line); len(m) == 2 {
			tpl.OldVal = strings.TrimSpace(m[1])
			tpl.HasAssign = true
		}
	}

	// 3. Extract assignment RHS value and mask values in deterministic order.
	masked := line
	var vals []string
	addVal := func(v string) {
		v = strings.Trim(strings.TrimSpace(v), `"'「」`+"`.,;:()（）")
		if v == "" {
			return
		}
		if !slices.Contains(vals, v) {
			vals = append(vals, v)
		}
	}

	// Mask transition phrase tails so "migrated from A to B" and "uses C" share subject template!
	masked = reTransFromToEN.ReplaceAllStringFunc(masked, func(s string) string {
		if m := reTransFromToEN.FindStringSubmatch(s); len(m) == 3 {
			addVal(m[2])
		}
		return " <VAL> "
	})
	masked = reTransReplaceEN.ReplaceAllStringFunc(masked, func(s string) string {
		if m := reTransReplaceEN.FindStringSubmatch(s); len(m) == 3 {
			addVal(m[2])
		}
		return " <VAL> "
	})
	masked = reTransZH.ReplaceAllStringFunc(masked, func(s string) string {
		if m := reTransZH.FindStringSubmatch(s); len(m) == 3 {
			addVal(m[2])
		}
		return " <VAL> "
	})

	if m := reAssignZH.FindStringSubmatch(masked); len(m) == 2 {
		rhs := strings.TrimSpace(m[1])
		if rhs != "" && rhs != "<VAL>" {
			tpl.HasAssign = true
			addVal(rhs)
			if tpl.PrimaryVal == "" {
				tpl.PrimaryVal = strings.Trim(rhs, `"'「」`+"`.,;:()（）")
			}
			masked = reAssignZH.ReplaceAllString(masked, " <VAL> ")
		}
	} else if m := reAssignEN.FindStringSubmatch(masked); len(m) == 2 {
		rhs := strings.TrimSpace(m[1])
		if rhs != "" && rhs != "<VAL>" {
			tpl.HasAssign = true
			addVal(rhs)
			if tpl.PrimaryVal == "" {
				tpl.PrimaryVal = strings.Trim(rhs, `"'「」`+"`.,;:()（）")
			}
			masked = reAssignEN.ReplaceAllString(masked, " <VAL> ")
		}
	}

	maskWith := func(re *regexp.Regexp) {
		masked = re.ReplaceAllStringFunc(masked, func(s string) string {
			addVal(s)
			return " <VAL> "
		})
	}
	maskWith(reMaskQuote)
	maskWith(reMaskDate)
	maskWith(reMaskVersion)
	maskWith(reNamedVersion)
	maskWith(reMaskNumUnit)
	maskWith(reMaskHexHash)
	maskWith(reMaskBareNum)

	if tpl.PrimaryVal == "" && len(vals) > 0 {
		tpl.PrimaryVal = vals[0]
	}
	tpl.Values = vals

	// 4. Tokenize masked template: lowercase ASCII words (synonym-normalized) + CJK character bigrams.
	tokSet := map[string]bool{}
	var cjkBuf []rune
	flushCJK := func() {
		if len(cjkBuf) == 1 {
			tokSet[string(cjkBuf)] = true
		} else if len(cjkBuf) >= 2 {
			full := string(cjkBuf)
			if canon, ok := slotAttrSynonyms[full]; ok {
				tokSet[canon] = true
			}
			for i := 0; i < len(cjkBuf)-1; i++ {
				bg := string(cjkBuf[i : i+2])
				if !isTemplateStopword(bg) {
					if canon, ok := slotAttrSynonyms[bg]; ok {
						tokSet[canon] = true
					} else {
						tokSet[bg] = true
					}
				}
			}
		}
		cjkBuf = cjkBuf[:0]
	}
	var asciiBuf strings.Builder
	flushASCII := func() {
		if asciiBuf.Len() == 0 {
			return
		}
		w := strings.ToLower(asciiBuf.String())
		asciiBuf.Reset()
		if w == "val" || len(w) < 2 || isTemplateStopword(w) {
			return
		}
		if canon, ok := slotAttrSynonyms[w]; ok {
			w = canon
		}
		tokSet[w] = true
	}
	for _, r := range masked {
		if r < 128 {
			flushCJK()
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				asciiBuf.WriteRune(r)
			} else {
				flushASCII()
			}
		} else if isCJKRune(r) {
			flushASCII()
			cjkBuf = append(cjkBuf, r)
		} else {
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()

	tpl.Tokens = sortedSetKeys(tokSet)
	if len(tpl.Tokens) > 0 {
		sum := sha256.Sum256([]byte("slot-tpl@1:" + strings.Join(tpl.Tokens, "|") + "#" + strings.Join(tpl.Qualifiers, ",")))
		tpl.Fingerprint = uint64(sum[0])<<56 | uint64(sum[1])<<48 | uint64(sum[2])<<40 | uint64(sum[3])<<32 |
			uint64(sum[4])<<24 | uint64(sum[5])<<16 | uint64(sum[6])<<8 | uint64(sum[7])
	}
	tpl.HighAnchors = ExtractTextAnchors(line)
	return tpl
}

func isTemplateStopword(w string) bool {
	switch w {
	case "the", "a", "an", "is", "are", "was", "were", "be", "to", "of", "in", "on", "for", "with", "at", "by", "from", "now", "currently", "current", "latest", "active", "what", "which", "uses", "use", "using", "switched", "migrated", "upgraded", "changed", "updated", "set",
		"当前", "目前", "现在", "最新", "现行", "最近", "已经", "改为", "换成", "使用", "采用", "升级", "迁移", "切换", "我们", "什么", "哪个", "多少":
		return true
	}
	return false
}

func isCJKParticle(r rune) bool {
	switch r {
	case '的', '了', '吗', '呢', '吧', '呀', '啊', '么', '是', '在', '有', '和', '与', '及':
		return true
	}
	return false
}

func isCJKRune(r rune) bool {
	return unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r)
}

func stringSetJaccard(a, b []string) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	setA := make(map[string]bool, len(a))
	for _, x := range a {
		setA[x] = true
	}
	inter := 0
	for _, x := range b {
		if setA[x] {
			inter++
		}
	}
	union := len(setA) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// QualifiersCompatible returns false if two templates carry conflicting environment/host modifiers.
func QualifiersCompatible(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	return slices.Equal(a, b)
}

// --- A3: Write-Time Key Completion ---

// KeyCompletionResult captures the outcome of write-time slot key completion (A3).
type KeyCompletionResult struct {
	Key         string
	KeyBy       string // "given" | "canon" | "infer@1"
	KeyGiven    string
	Confidence  float64
	AltKeys     []string
	FoldedPrev  string // ID of existing head this write likely updates
	FoldedTitle string
}

func isProtectedSlotKey(k string) bool {
	return isReservedEntitySubjectKey(k) || strings.HasPrefix(strings.TrimSpace(k), "concept.alias.")
}

// CompleteSlotKeyOnWrite executes A1 canonicalization + A3 write-time key completion
// for declarative state entries. Never mutates non-state, observation, event, or amend records.
func CompleteSlotKeyOnWrite(req RecordInput, existing []EntryV4, amend AmendOverlay) KeyCompletionResult {
	tLaw := req.TemporalLaw
	if tLaw == "" {
		if IsGrainKind(req.Kind) {
			tLaw = "grain"
		} else {
			tLaw = "state"
		}
	}
	if tLaw != "state" || req.Kind == "observation" || req.Kind == "event" || req.Kind == "amend" {
		return KeyCompletionResult{Key: strings.TrimSpace(req.SubjectKey)}
	}
	dsu := BuildKeyDSU(existing, amend)
	given := strings.TrimSpace(req.SubjectKey)
	if given != "" {
		if isProtectedSlotKey(given) {
			return KeyCompletionResult{Key: given, KeyBy: "given"}
		}
		canon := dsu.Canonical(given)
		if canon != "" && canon != given && subjectPattern.MatchString(canon) && !isProtectedSlotKey(canon) {
			prevID, prevTitle := latestActiveEntryForKey(existing, amend, dsu, canon)
			return KeyCompletionResult{
				Key:         canon,
				KeyBy:       "canon",
				KeyGiven:    given,
				Confidence:  1.0,
				FoldedPrev:  prevID,
				FoldedTitle: prevTitle,
			}
		}
		prevID, prevTitle := latestActiveEntryForKey(existing, amend, dsu, given)
		return KeyCompletionResult{
			Key:         given,
			KeyBy:       "given",
			Confidence:  1.0,
			FoldedPrev:  prevID,
			FoldedTitle: prevTitle,
		}
	}

	// Unkeyed state write: attempt declarative template + slot match.
	tpl := ExtractDeclarativeTemplate(req.Title, req.Body)
	if !tpl.HasAssign || tpl.PrimaryVal == "" || len(tpl.Tokens) == 0 {
		return KeyCompletionResult{}
	}

	// Score against existing named explicit slots ONLY (O(N_explicit), avoiding O(N^2) on 20k unkeyed writes).
	type namedHead struct {
		key   string
		entry EntryV4
		ts    time.Time
	}
	headsByKey := make(map[string]namedHead)
	for _, e := range existing {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		ek := slotKeyOf(e, amend)
		if ek == "" || isProtectedSlotKey(ek) {
			continue
		}
		ck := dsu.Canonical(ek)
		if ck == "" || strings.HasPrefix(ck, "~t:") || isProtectedSlotKey(ck) {
			continue
		}
		ts := entryEffectiveTime(e)
		prev, exists := headsByKey[ck]
		if !exists || ts.After(prev.ts) || (ts.Equal(prev.ts) && e.ID > prev.entry.ID) {
			headsByKey[ck] = namedHead{key: ck, entry: e, ts: ts}
		}
	}
	type cand struct {
		key   string
		score float64
		head  string
		title string
	}
	var cands []cand
	for ck, nh := range headsByKey {
		htpl := ExtractDeclarativeTemplate(nh.entry.Title, nh.entry.Body)
		if !QualifiersCompatible(tpl.Qualifiers, htpl.Qualifiers) {
			continue
		}
		// Score = max(template Jaccard, key-token Jaccard) + transition oldVal bonus.
		jTpl := stringSetJaccard(tpl.Tokens, htpl.Tokens)
		keyToks := slotKeyTokenSet(ck)
		jKey := stringSetJaccard(tpl.Tokens, keyToks)
		sc := max(jTpl, jKey)
		if tpl.OldVal != "" && htpl.PrimaryVal != "" && strings.EqualFold(tpl.OldVal, htpl.PrimaryVal) {
			sc = max(sc, 0.90)
		}
		if sc >= 0.45 {
			cands = append(cands, cand{key: ck, score: sc, head: nh.entry.ID, title: nh.entry.Title})
		}
	}
	slices.SortFunc(cands, func(a, b cand) int {
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.key, b.key)
	})

	if len(cands) > 0 && cands[0].score >= 0.80 {
		return KeyCompletionResult{
			Key:         cands[0].key,
			KeyBy:       "infer@1",
			Confidence:  cands[0].score,
			FoldedPrev:  cands[0].head,
			FoldedTitle: cands[0].title,
		}
	}
	if len(cands) > 0 && cands[0].score >= 0.50 {
		var alts []string
		for i := 1; i < len(cands) && len(alts) < 2; i++ {
			alts = append(alts, cands[i].key)
		}
		return KeyCompletionResult{
			Key:         cands[0].key,
			KeyBy:       "infer@1",
			Confidence:  cands[0].score,
			AltKeys:     alts,
			FoldedPrev:  cands[0].head,
			FoldedTitle: cands[0].title,
		}
	}

	// p < 0.5: mint anchor.attr ONLY for concise declarative state statements (<= 5 template tokens)
	// where both a clean ASCII subject anchor and a known attribute exist.
	if len(tpl.Tokens) <= 5 {
		minted := mintSlotKeyFromTemplate(tpl)
		if minted != "" && subjectPattern.MatchString(minted) && !isProtectedSlotKey(minted) {
			return KeyCompletionResult{
				Key:        minted,
				KeyBy:      "infer@1",
				Confidence: 0.45,
			}
		}
	}
	return KeyCompletionResult{}
}

func slotKeyTokenSet(key string) []string {
	norm := NormalizeSlotKey(key)
	parts := slotKeySplitRe.Split(norm, -1)
	var out []string
	for _, p := range parts {
		if len(p) >= 2 {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func mintSlotKeyFromTemplate(tpl DeclarativeTemplate) string {
	var anchor, attr string
	for _, tok := range tpl.Tokens {
		if containsNonASCII(tok) || !subjectPattern.MatchString(tok) {
			continue
		}
		if canon, isAttr := slotAttrSynonyms[tok]; isAttr {
			if attr == "" {
				attr = canon
			}
		} else if anchor == "" && len(tok) >= 2 && !envQualifierWords[tok] {
			anchor = tok
		}
	}
	if anchor == "" || attr == "" || anchor == attr {
		return ""
	}
	if len(tpl.Qualifiers) == 1 && subjectPattern.MatchString(tpl.Qualifiers[0]) && !containsNonASCII(tpl.Qualifiers[0]) {
		return tpl.Qualifiers[0] + "." + anchor + "." + attr
	}
	return anchor + "." + attr
}

func latestActiveEntryForKey(entries []EntryV4, amend AmendOverlay, dsu *KeyDSU, canonKey string) (string, string) {
	fold := FoldEntriesV4(entries)
	var best EntryV4
	var bestTS time.Time
	found := false
	for _, e := range fold.ActiveEntries {
		if e.Erased || e.Kind == "amend" || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		k := slotKeyOf(e, amend)
		if k == "" || dsu.Canonical(k) != canonKey {
			continue
		}
		ts := entryEffectiveTime(e)
		if !found || ts.After(bestTS) || (ts.Equal(bestTS) && e.ID > best.ID) {
			best = e
			bestTS = ts
			found = true
		}
	}
	if !found {
		return "", ""
	}
	return best.ID, best.Title
}

// --- A4: Read-Time Implicit Folding & SlotIndex ---

// TurnRef points to a fresh-tail challenger turn in sessions/ newer than a slot Head.
type TurnRef struct {
	Ref       string `json:"ref"`
	Timestamp string `json:"timestamp,omitempty"`
	Role      string `json:"role,omitempty"`
	Quote     string `json:"quote,omitempty"`
	NewValue  string `json:"new_value,omitempty"`
}

// Slot represents one folded mutable-state identity (explicit key or implicit `~t:<hash>`).
type Slot struct {
	Key            string    `json:"key"`
	Implicit       bool      `json:"implicit,omitempty"`
	Head           string    `json:"head"`
	HeadTitle      string    `json:"head_title,omitempty"`
	HeadValue      string    `json:"head_value,omitempty"`
	HeadProvenance string    `json:"head_provenance,omitempty"`
	Chain          []string  `json:"chain,omitempty"`         // folded older entry IDs, newest -> oldest
	ChainValues    []string  `json:"chain_values,omitempty"`  // historical values corresponding to Chain
	InferredFold   bool      `json:"inferred_fold,omitempty"` // true if any Chain member was shadow-folded without explicit supersedes/resolves
	Tpl            uint64    `json:"tpl,omitempty"`
	TemplateTokens []string  `json:"template_tokens,omitempty"`
	Qualifiers     []string  `json:"qualifiers,omitempty"`
	CoreAnchors    []string  `json:"core_anchors,omitempty"`
	AsOf           time.Time `json:"as_of,omitempty"`
	Conf           float32   `json:"conf"` // 1.0 = explicit or human-amended; < 1.0 = inferred/implicit
	Split          bool      `json:"split,omitempty"`
	SplitHeads     []string  `json:"split_heads,omitempty"`
	Challenger     *TurnRef  `json:"challenger,omitempty"`
}

type slotBM25Posting struct {
	slotIdx int
	tf      int
}

// SlotIndex holds all folded explicit and implicit slots plus shadow-fold lookups.
type SlotIndex struct {
	FoldRev      int               `json:"fold_rev"`
	Slots        []Slot            `json:"slots"`
	ByKey        map[string]int    `json:"-"`
	ShadowFolded map[string]string `json:"-"` // oldEntryID -> headEntryID
	EntrySlotKey map[string]string `json:"-"` // entryID -> slot.Key
	DSU          *KeyDSU           `json:"-"`
	partial      bool              `json:"-"` // true when built with skipCoreAnchors (must never be cached)

	bm25Once     sync.Once                    `json:"-"`
	bm25Postings map[string][]slotBM25Posting `json:"-"`
	bm25DF       map[string]int               `json:"-"`
	bm25DL       []float64                    `json:"-"`
	bm25AvgDL    float64                      `json:"-"`
}

func (si *SlotIndex) ensureBM25() {
	si.bm25Once.Do(func() {
		N := len(si.Slots)
		si.bm25Postings = make(map[string][]slotBM25Posting)
		si.bm25DF = make(map[string]int)
		si.bm25DL = make([]float64, N)
		totalLen := 0
		for i, sl := range si.Slots {
			cardText := sl.Key + " " + strings.Join(sl.TemplateTokens, " ") + " " + sl.HeadTitle + " " + sl.HeadValue + " " + strings.Join(sl.ChainValues, " ")
			tf := slotCardTokenCounts(cardText)
			si.bm25DL[i] = float64(max(1, len(tf)))
			totalLen += len(tf)
			for t, cnt := range tf {
				si.bm25DF[t]++
				si.bm25Postings[t] = append(si.bm25Postings[t], slotBM25Posting{slotIdx: i, tf: cnt})
			}
		}
		if N > 0 {
			si.bm25AvgDL = max(1.0, float64(totalLen)/float64(N))
		} else {
			si.bm25AvgDL = 1.0
		}
	})
}

type slotMember struct {
	entry EntryV4
	tpl   DeclarativeTemplate
	ts    time.Time
}

type slotMemberPtr struct {
	entry     *EntryV4
	tpl       DeclarativeTemplate
	tplLoaded bool
	ts        time.Time
}

// BuildSlotIndex folds all canonical state entries into explicit & implicit slots (A1+A2+A4)
// assuming an ungoverned/personal ledger (no active controllers). Callers holding ConfigV3
// should use BuildSlotIndexWithGovernance.
func BuildSlotIndex(entries []EntryV4, amend AmendOverlay) *SlotIndex {
	return BuildSlotIndexWithGovernance(entries, amend, false)
}

type anchorOracle struct {
	ctx        context.Context
	docs       []EntryV4
	lastIdx    map[string]int // skips erased/amend/observation; duplicate ID last-wins (matches old entryAnchors)
	memo       map[string][]string
	df         map[string]int // nil until ensureDF() runs
	totalDocs  int            // max(1, len(canonical))
	eligible   int            // count of non-erased, non-amend, non-observation entries in canonical
	extracts   int            // instrumentation for pair-local extraction tests
	parallelDF bool           // true if ensureDF executed its parallel worker branch
	canceled   bool
}

func newAnchorOracle(canonical []EntryV4) *anchorOracle {
	return newAnchorOracleCtx(context.Background(), canonical)
}

func newAnchorOracleCtx(ctx context.Context, canonical []EntryV4) *anchorOracle {
	if ctx == nil {
		ctx = context.Background()
	}
	o := &anchorOracle{
		ctx:       ctx,
		docs:      canonical,
		lastIdx:   make(map[string]int, len(canonical)),
		memo:      make(map[string][]string),
		totalDocs: max(1, len(canonical)),
	}
	for i, e := range canonical {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		o.lastIdx[e.ID] = i
		o.eligible++
	}
	return o
}

func (o *anchorOracle) anchorsOf(id string) []string {
	if anch, ok := o.memo[id]; ok {
		return anch
	}
	idx, ok := o.lastIdx[id]
	if !ok {
		return nil
	}
	anch := ExtractEntryAnchors(o.docs[idx])
	o.memo[id] = anch
	o.extracts++
	return anch
}

func commonRankableAnchors(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	setA := make(map[string]struct{}, len(a))
	for _, x := range a {
		if !strings.HasPrefix(x, "topic:") && !strings.HasPrefix(x, "tag:") {
			setA[x] = struct{}{}
		}
	}
	if len(setA) == 0 {
		return nil
	}
	var common []string
	for _, x := range b {
		if _, ok := setA[x]; ok {
			common = append(common, x)
		}
	}
	return common
}

func (o *anchorOracle) ensureDF() {
	if o.df != nil {
		return
	}
	df := make(map[string]int)
	var work []int
	for i, e := range o.docs {
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		if i == o.lastIdx[e.ID] {
			if anch, ok := o.memo[e.ID]; ok {
				for _, a := range anch {
					if !strings.HasPrefix(a, "topic:") && !strings.HasPrefix(a, "tag:") {
						df[a]++
					}
				}
				continue
			}
		}
		work = append(work, i)
	}
	if len(work) > 0 {
		workers := min(8, max(1, runtime.GOMAXPROCS(0)))
		if len(work) < 64 || workers == 1 {
			for wi, idx := range work {
				if wi&127 == 0 && o.ctx.Err() != nil {
					o.canceled = true
					return
				}
				anch := ExtractEntryAnchors(o.docs[idx])
				o.extracts++
				e := o.docs[idx]
				if idx == o.lastIdx[e.ID] {
					o.memo[e.ID] = anch
				}
				for _, a := range anch {
					if !strings.HasPrefix(a, "topic:") && !strings.HasPrefix(a, "tag:") {
						df[a]++
					}
				}
			}
		} else {
			if workers > len(work) {
				workers = len(work)
			}
			o.parallelDF = true
			localDFs := make([]map[string]int, workers)
			workerPanics := make([]any, workers)
			extracted := make([][]string, len(work))
			chunk := (len(work) + workers - 1) / workers
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				start := w * chunk
				if start >= len(work) {
					break
				}
				end := min(len(work), start+chunk)
				wg.Add(1)
				go func(wi, s, e int) {
					defer wg.Done()
					defer func() {
						if r := recover(); r != nil {
							workerPanics[wi] = r
						}
					}()
					ldf := make(map[string]int)
					for p := s; p < e; p++ {
						if (p-s)&127 == 0 && o.ctx.Err() != nil {
							return
						}
						idx := work[p]
						anch := ExtractEntryAnchors(o.docs[idx])
						extracted[p] = anch
						for _, a := range anch {
							if !strings.HasPrefix(a, "topic:") && !strings.HasPrefix(a, "tag:") {
								ldf[a]++
							}
						}
					}
					localDFs[wi] = ldf
				}(w, start, end)
			}
			wg.Wait()
			for _, pv := range workerPanics {
				if pv != nil {
					panic(pv)
				}
			}
			if o.ctx.Err() != nil {
				o.canceled = true
				return
			}
			o.extracts += len(work)
			for _, ldf := range localDFs {
				for a, c := range ldf {
					df[a] += c
				}
			}
			for p, idx := range work {
				e := o.docs[idx]
				if idx == o.lastIdx[e.ID] {
					o.memo[e.ID] = extracted[p]
				}
			}
		}
	}
	o.df = df
}

func (o *anchorOracle) sharesHighIDF(idA, idB string) bool {
	common := commonRankableAnchors(o.anchorsOf(idA), o.anchorsOf(idB))
	if len(common) == 0 {
		return false
	}
	limit := max(5.0, float64(o.totalDocs)*0.35)
	// Exact short-circuit (verified K4: ExtractEntryAnchors deduplicates per entry,
	// so every anchor present in idA has 1 <= df[a] <= o.eligible <= limit).
	if float64(o.eligible) <= limit {
		return true
	}
	o.ensureDF()
	for _, a := range common {
		if df := o.df[a]; df > 0 && float64(df) <= limit {
			return true
		}
	}
	return false
}

func (o *anchorOracle) isHighIDF(a string) bool {
	if strings.HasPrefix(a, "topic:") || strings.HasPrefix(a, "tag:") {
		return false
	}
	limit := max(5.0, float64(o.totalDocs)*0.35)
	if float64(o.eligible) <= limit {
		return true
	}
	o.ensureDF()
	df := o.df[a]
	return df > 0 && float64(df) <= limit
}

// BuildSlotIndexWithGovernance folds all canonical state entries into explicit & implicit slots
// while applying controller-aware human provenance tie-breaking (told:human✓ > told:human > told:agent).
func BuildSlotIndexWithGovernance(entries []EntryV4, amend AmendOverlay, hasActiveControllers bool) *SlotIndex {
	fold := FoldEntriesV4(entries)
	si, _ := buildSlotIndexSem(fold, amend, hasActiveControllers, false, defaultSlotSemantics())
	return si
}

func buildSlotIndexForDueReviews(fold FoldResult, amend AmendOverlay, hasActiveControllers bool) *SlotIndex {
	si, _ := buildSlotIndexSem(fold, amend, hasActiveControllers, true, defaultSlotSemantics())
	return si
}

func buildSlotIndexForPortrait(fold FoldResult, amend AmendOverlay, hasActiveControllers bool) (*SlotIndex, *anchorOracle) {
	return buildSlotIndexSem(fold, amend, hasActiveControllers, true, defaultSlotSemantics())
}

func buildSlotIndexInternal(fold FoldResult, amend AmendOverlay, hasActiveControllers bool, skipCoreAnchors bool) (*SlotIndex, *anchorOracle) {
	return buildSlotIndexSem(fold, amend, hasActiveControllers, skipCoreAnchors, defaultSlotSemantics())
}

func buildSlotIndexSem(fold FoldResult, amend AmendOverlay, hasActiveControllers bool, skipCoreAnchors bool, sem slotSemantics) (*SlotIndex, *anchorOracle) {
	return buildSlotIndexSemCtx(context.Background(), fold, amend, hasActiveControllers, skipCoreAnchors, sem)
}

func buildSlotIndexSemCtx(ctx context.Context, fold FoldResult, amend AmendOverlay, hasActiveControllers bool, skipCoreAnchors bool, sem slotSemantics) (*SlotIndex, *anchorOracle) {
	if ctx == nil {
		ctx = context.Background()
	}
	if sem.KeyOf == nil {
		sem = defaultSlotSemantics()
	}
	si := &SlotIndex{
		FoldRev:      sem.Rev,
		ByKey:        make(map[string]int),
		ShadowFolded: make(map[string]string),
		EntrySlotKey: make(map[string]string),
		partial:      skipCoreAnchors,
	}
	dsu := sem.DSU(fold.Canonical, amend)
	si.DSU = dsu

	oracle := newAnchorOracleCtx(ctx, fold.Canonical)
	var stateEntries []*EntryV4
	for i := range fold.Canonical {
		e := &fold.Canonical[i]
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		if e.EffectiveTemporalLaw() == "state" {
			stateEntries = append(stateEntries, e)
		}
	}

	// Respect explicit amend.fold "no:<id>" constraints.
	foldBlocked := func(idA, idB string) bool {
		if slices.Contains(amend.FoldByTarget[idA].No, idB) || slices.Contains(amend.FoldByTarget[idB].No, idA) {
			return true
		}
		return false
	}
	foldForced := func(idA, idB string) bool {
		return slices.Contains(amend.FoldByTarget[idA].Yes, idB) || slices.Contains(amend.FoldByTarget[idB].Yes, idA)
	}

	ensureTpl := func(m *slotMemberPtr) {
		if !m.tplLoaded {
			m.tpl = ExtractDeclarativeTemplate(m.entry.Title, m.entry.Body)
			m.tplLoaded = true
		}
	}

	byExplicitKey := make(map[string][]slotMemberPtr)
	var unkeyed []slotMemberPtr
	memberByID := make(map[string]slotMemberPtr, len(stateEntries))

	for _, e := range stateEntries {
		ts := entryEffectiveTime(*e)
		if ts.IsZero() {
			if vf := ExtractValidFromText(e.Title + " " + e.Body); vf != "" {
				if pt, err := parseFlexibleTime(vf); err == nil {
					ts = pt
				}
			}
		}
		m := slotMemberPtr{entry: e, ts: ts}
		memberByID[e.ID] = m

		effKey := sem.KeyOf(*e, amend)
		if effKey != "" {
			ck := dsu.Canonical(effKey)
			byExplicitKey[ck] = append(byExplicitKey[ck], m)
		} else {
			unkeyed = append(unkeyed, m)
		}
	}

	// Handle explicit amend.fold="yes:<id>" linking unkeyed entries into explicit slots.
	var remainingUnkeyed []slotMemberPtr
	for _, m := range unkeyed {
		linkedKey := ""
		for _, yID := range amend.FoldByTarget[m.entry.ID].Yes {
			if other, ok := memberByID[yID]; ok {
				okKey := sem.KeyOf(*other.entry, amend)
				if okKey != "" {
					linkedKey = dsu.Canonical(okKey)
					break
				}
			}
		}
		if linkedKey != "" {
			byExplicitKey[linkedKey] = append(byExplicitKey[linkedKey], m)
		} else {
			remainingUnkeyed = append(remainingUnkeyed, m)
		}
	}
	unkeyed = remainingUnkeyed

	// Build inverted indices over explicit slots ONLY when unkeyed entries exist to match against them.
	explicitByTok := make(map[string][]string)
	explicitByVal := make(map[string][]string)
	if len(unkeyed) > 0 {
		for i := range unkeyed {
			ensureTpl(&unkeyed[i])
		}
		for ck, grp := range byExplicitKey {
			if len(grp) == 0 {
				continue
			}
			for j := range grp {
				ensureTpl(&grp[j])
			}
			byExplicitKey[ck] = grp
			for _, tok := range grp[0].tpl.Tokens {
				explicitByTok[tok] = append(explicitByTok[tok], ck)
			}
			for _, gm := range grp {
				if gm.tpl.PrimaryVal != "" {
					lv := strings.ToLower(gm.tpl.PrimaryVal)
					explicitByVal[lv] = append(explicitByVal[lv], ck)
				}
			}
		}
	}

	// Try folding unkeyed entries into matching explicit slots ONLY on strong transition phrase or high template overlap.
	var stillUnkeyed []slotMemberPtr
	for _, m := range unkeyed {
		candSet := make(map[string]bool)
		for _, tok := range m.tpl.Tokens {
			for _, ck := range explicitByTok[tok] {
				candSet[ck] = true
			}
		}
		if m.tpl.OldVal != "" {
			for _, ck := range explicitByVal[strings.ToLower(m.tpl.OldVal)] {
				candSet[ck] = true
			}
		}
		bestKey := ""
		bestScore := 0.0
		for _, ck := range sortedSetKeys(candSet) {
			grp := byExplicitKey[ck]
			if len(grp) == 0 {
				continue
			}
			rep := grp[0]
			if foldBlocked(m.entry.ID, rep.entry.ID) || !QualifiersCompatible(m.tpl.Qualifiers, rep.tpl.Qualifiers) {
				continue
			}
			sc := stringSetJaccard(m.tpl.Tokens, rep.tpl.Tokens)
			if m.tpl.OldVal != "" && len(m.tpl.Values) > 0 && len(rep.tpl.Values) > 0 && sc < 0.92 && bestScore < 0.92 {
				for _, gm := range grp {
					if gm.tpl.PrimaryVal != "" && strings.EqualFold(m.tpl.OldVal, gm.tpl.PrimaryVal) && oracle.sharesHighIDF(m.entry.ID, gm.entry.ID) {
						sc = 0.92
						break
					}
				}
			}
			if sc >= 0.80 && len(m.tpl.Values) > 0 && len(rep.tpl.Values) > 0 && sc > bestScore {
				if len(m.tpl.Tokens) >= 2 || oracle.sharesHighIDF(m.entry.ID, rep.entry.ID) {
					bestScore = sc
					bestKey = ck
				}
			}
		}
		if bestKey != "" {
			byExplicitKey[bestKey] = append(byExplicitKey[bestKey], m)
			if m.tpl.PrimaryVal != "" {
				lv := strings.ToLower(m.tpl.PrimaryVal)
				explicitByVal[lv] = append(explicitByVal[lv], bestKey)
			}
		} else {
			stillUnkeyed = append(stillUnkeyed, m)
		}
	}
	unkeyed = stillUnkeyed

	// Cluster remaining unkeyed state entries via Drain template matching (A4) using inverted token/value index.
	// Sort deterministically by ID before clustering.
	slices.SortFunc(unkeyed, func(a, b slotMemberPtr) int {
		return strings.Compare(a.entry.ID, b.entry.ID)
	})
	type impCluster struct {
		members []slotMemberPtr
		conf    float32
	}
	var clusters []impCluster
	clusterByTok := make(map[string][]int)
	clusterByVal := make(map[string][]int)
	clusterByEntryID := make(map[string]int)
	indexClusterMember := func(ci int, m slotMemberPtr, isRep bool) {
		clusterByEntryID[m.entry.ID] = ci
		if isRep {
			for _, tok := range m.tpl.Tokens {
				clusterByTok[tok] = append(clusterByTok[tok], ci)
			}
		}
		if m.tpl.PrimaryVal != "" {
			lv := strings.ToLower(m.tpl.PrimaryVal)
			clusterByVal[lv] = append(clusterByVal[lv], ci)
		}
		if m.tpl.OldVal != "" {
			lv := strings.ToLower(m.tpl.OldVal)
			clusterByVal[lv] = append(clusterByVal[lv], ci)
		}
	}
	for _, m := range unkeyed {
		if len(m.tpl.Values) == 0 || len(m.tpl.Tokens) == 0 {
			continue
		}
		candClusters := make(map[int]bool)
		for _, yID := range amend.FoldByTarget[m.entry.ID].Yes {
			if ci, ok := clusterByEntryID[yID]; ok {
				candClusters[ci] = true
			}
		}
		for _, tok := range m.tpl.Tokens {
			for _, ci := range clusterByTok[tok] {
				candClusters[ci] = true
			}
		}
		if m.tpl.OldVal != "" {
			for _, ci := range clusterByVal[strings.ToLower(m.tpl.OldVal)] {
				candClusters[ci] = true
			}
		}
		if m.tpl.PrimaryVal != "" {
			for _, ci := range clusterByVal[strings.ToLower(m.tpl.PrimaryVal)] {
				candClusters[ci] = true
			}
		}
		candList := make([]int, 0, len(candClusters))
		for ci := range candClusters {
			candList = append(candList, ci)
		}
		slices.Sort(candList)

		placed := false
		for _, ci := range candList {
			rep := clusters[ci].members[0]
			if foldBlocked(m.entry.ID, rep.entry.ID) {
				continue
			}
			forced := false
			for _, cm := range clusters[ci].members {
				if foldForced(m.entry.ID, cm.entry.ID) {
					forced = true
					break
				}
			}
			if forced {
				clusters[ci].members = append(clusters[ci].members, m)
				clusters[ci].conf = 1.0
				indexClusterMember(ci, m, false)
				placed = true
				break
			}
			if !QualifiersCompatible(m.tpl.Qualifiers, rep.tpl.Qualifiers) {
				continue
			}
			jac := stringSetJaccard(m.tpl.Tokens, rep.tpl.Tokens)
			sameValCount := len(m.tpl.Values) == len(rep.tpl.Values)
			transMatch := false
			if m.tpl.OldVal != "" {
				for _, cm := range clusters[ci].members {
					if cm.tpl.PrimaryVal != "" && strings.EqualFold(m.tpl.OldVal, cm.tpl.PrimaryVal) {
						transMatch = true
						break
					}
				}
			}
			if !transMatch {
				for _, cm := range clusters[ci].members {
					if cm.tpl.OldVal != "" && m.tpl.PrimaryVal != "" && strings.EqualFold(cm.tpl.OldVal, m.tpl.PrimaryVal) {
						transMatch = true
						break
					}
				}
			}
			matched := (jac >= 0.80 && sameValCount && len(m.tpl.Tokens) >= 2) || (transMatch && jac >= 0.5)
			if !matched && ((jac >= 0.80 && sameValCount) || transMatch) {
				matched = oracle.sharesHighIDF(m.entry.ID, rep.entry.ID)
			}
			if matched {
				clusters[ci].members = append(clusters[ci].members, m)
				if float32(jac) < clusters[ci].conf && !transMatch {
					clusters[ci].conf = float32(jac)
				}
				indexClusterMember(ci, m, false)
				placed = true
				break
			}
		}
		if !placed {
			ci := len(clusters)
			clusters = append(clusters, impCluster{members: []slotMemberPtr{m}, conf: 0.85})
			indexClusterMember(ci, m, true)
		}
	}

	finalizeSlot := func(key string, implicit bool, conf float32, members []slotMemberPtr) Slot {
		if len(members) == 1 {
			head := &members[0]
			if !skipCoreAnchors {
				ensureTpl(head)
			}
			headVal := ""
			if head.tplLoaded {
				headVal = firstNonEmptyString(head.tpl.PrimaryVal, truncateRunes(head.entry.Title, 48))
			}
			sl := Slot{
				Key:            key,
				Implicit:       implicit,
				Head:           head.entry.ID,
				HeadTitle:      head.entry.Title,
				HeadValue:      headVal,
				HeadProvenance: head.entry.Provenance,
				Tpl:            head.tpl.Fingerprint,
				TemplateTokens: head.tpl.Tokens,
				Qualifiers:     head.tpl.Qualifiers,
				AsOf:           head.ts,
				Conf:           conf,
			}
			if !skipCoreAnchors {
				anchSet := map[string]bool{}
				for _, a := range oracle.anchorsOf(head.entry.ID) {
					if oracle.isHighIDF(a) {
						anchSet[a] = true
					}
				}
				sl.CoreAnchors = sortedSetKeys(anchSet)
			}
			si.EntrySlotKey[head.entry.ID] = key
			return sl
		}

		for i := range members {
			ensureTpl(&members[i])
		}
		// Check explicit supersedes parent/child links inside group.
		supBy := make(map[string]bool)
		for _, m := range members {
			for _, p := range m.entry.Parents() {
				supBy[p] = true
			}
		}
		// Sort newest / active first: non-superseded > superseded, later effective time > earlier, human > agent, ID desc.
		slices.SortFunc(members, func(a, b slotMemberPtr) int {
			aSup := supBy[a.entry.ID] || fold.SupersededSet[a.entry.ID]
			bSup := supBy[b.entry.ID] || fold.SupersededSet[b.entry.ID]
			if aSup != bSup {
				if !aSup {
					return -1
				}
				return 1
			}
			if !a.ts.Equal(b.ts) {
				if a.ts.After(b.ts) {
					return -1
				}
				return 1
			}
			aTier := humanTrustTier(*a.entry, hasActiveControllers)
			bTier := humanTrustTier(*b.entry, hasActiveControllers)
			if aTier != bTier {
				if aTier > bTier {
					return -1
				}
				return 1
			}
			return strings.Compare(b.entry.ID, a.entry.ID)
		})

		head := members[0]
		sl := Slot{
			Key:            key,
			Implicit:       implicit,
			Head:           head.entry.ID,
			HeadTitle:      head.entry.Title,
			HeadValue:      firstNonEmptyString(head.tpl.PrimaryVal, truncateRunes(head.entry.Title, 48)),
			HeadProvenance: head.entry.Provenance,
			Tpl:            head.tpl.Fingerprint,
			TemplateTokens: head.tpl.Tokens,
			Qualifiers:     head.tpl.Qualifiers,
			AsOf:           head.ts,
			Conf:           conf,
		}

		// Detect slot split: >= 2 non-superseded active members with conflicting values
		// that have identical latest timestamp OR explicit conflicts_with (unfolded conflict).
		var activeDistinct []slotMemberPtr
		seenVals := map[string]bool{}
		for _, m := range members {
			if supBy[m.entry.ID] || fold.SupersededSet[m.entry.ID] {
				continue
			}
			v := strings.ToLower(strings.TrimSpace(firstNonEmptyString(m.tpl.PrimaryVal, m.entry.Title)))
			if !seenVals[v] {
				seenVals[v] = true
				activeDistinct = append(activeDistinct, m)
			}
		}
		if len(activeDistinct) >= 2 {
			// Check ALL active distinct members for explicit conflicts_with or
			// concurrency with head (within 1 second) so a 3+ member chain cannot
			// hide a conflict between head and activeDistinct[2+].
			split := false
			for i := 0; i < len(activeDistinct) && !split; i++ {
				for j := i + 1; j < len(activeDistinct); j++ {
					a, b := activeDistinct[i], activeDistinct[j]
					isExplicitConflict := slices.Contains(a.entry.ConflictsWith, b.entry.ID) ||
						slices.Contains(b.entry.ConflictsWith, a.entry.ID)
					concurrent := i == 0 && !a.ts.IsZero() && !b.ts.IsZero() && math.Abs(a.ts.Sub(b.ts).Seconds()) <= 1.0
					if isExplicitConflict || concurrent {
						split = true
						break
					}
				}
			}
			if split {
				sl.Split = true
				for _, ad := range activeDistinct {
					sl.SplitHeads = append(sl.SplitHeads, ad.entry.ID)
				}
			}
		}

		// Collect core anchors & shadow-folded chain.
		var anchSet map[string]bool
		if !skipCoreAnchors {
			anchSet = map[string]bool{}
			for _, a := range oracle.anchorsOf(head.entry.ID) {
				if oracle.isHighIDF(a) {
					anchSet[a] = true
				}
			}
		}
		for _, m := range members[1:] {
			sl.Chain = append(sl.Chain, m.entry.ID)
			sl.ChainValues = append(sl.ChainValues, firstNonEmptyString(m.tpl.PrimaryVal, truncateRunes(m.entry.Title, 32)))
			if !supBy[m.entry.ID] && !fold.SupersededSet[m.entry.ID] {
				sl.InferredFold = true
			}
			// Shadow-fold older entries unless part of an unresolved concurrent split.
			if !slices.Contains(sl.SplitHeads, m.entry.ID) {
				si.ShadowFolded[m.entry.ID] = head.entry.ID
			}
			if !skipCoreAnchors {
				for _, a := range oracle.anchorsOf(m.entry.ID) {
					if oracle.isHighIDF(a) {
						anchSet[a] = true
					}
				}
			}
		}
		if !skipCoreAnchors {
			sl.CoreAnchors = sortedSetKeys(anchSet)
		}
		for _, m := range members {
			si.EntrySlotKey[m.entry.ID] = key
		}
		return sl
	}

	// Finalize explicit slots in deterministic key order.
	for _, ck := range sortedMapKeys(byExplicitKey) {
		grp := byExplicitKey[ck]
		if len(grp) == 0 {
			continue
		}
		conf := float32(1.0)
		allInferred := true
		for _, m := range grp {
			if m.entry.KeyBy != "infer@1" || amend.KeyHumanSet[m.entry.ID] {
				allInferred = false
				break
			}
		}
		if allInferred {
			conf = 0.85
		}
		sl := finalizeSlot(ck, false, conf, grp)
		if fold.SupersededSet[sl.Head] {
			continue
		}
		si.ByKey[sl.Key] = len(si.Slots)
		si.Slots = append(si.Slots, sl)
	}

	// Finalize implicit slots (keep multi-version clusters AND single-entry strong declarations for A5/A6).
	for _, cl := range clusters {
		if len(cl.members) == 0 {
			continue
		}
		if len(cl.members) == 1 && !cl.members[0].tpl.HasAssign {
			continue
		}
		fp := cl.members[0].tpl.Fingerprint
		key := fmt.Sprintf("~t:%08x", uint32(fp>>32))
		// Avoid rare hash collision.
		if _, exists := si.ByKey[key]; exists {
			key = fmt.Sprintf("~t:%08x", uint32(fp))
		}
		sl := finalizeSlot(key, true, cl.conf, cl.members)
		if fold.SupersededSet[sl.Head] {
			continue
		}
		si.ByKey[sl.Key] = len(si.Slots)
		si.Slots = append(si.Slots, sl)
	}

	slices.SortFunc(si.Slots, func(a, b Slot) int {
		return strings.Compare(a.Key, b.Key)
	})
	si.ByKey = make(map[string]int, len(si.Slots))
	for i, sl := range si.Slots {
		si.ByKey[sl.Key] = i
	}
	return si, oracle
}

func sharesAnyAnchor(a, b []string, isHighIDF func(string) bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	setA := make(map[string]bool, len(a))
	for _, x := range a {
		if isHighIDF(x) {
			setA[x] = true
		}
	}
	for _, x := range b {
		if setA[x] {
			return true
		}
	}
	return false
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// --- Slot Card BM25 Resolver for IntentCurrent ---

// SlotMatch pairs a resolved Slot with its BM25 relevance score and optional premise conflict.
type SlotMatch struct {
	Slot            Slot
	Score           float64
	PremiseConflict string // A6 anti-sycophancy mirror line when query asserts an outdated value
}

// ResolveSlotsForQuery resolves topK slots matching a natural-language query using
// a lazily cached inverted BM25 index over slot cards (key tokens + template tokens + head title/value).
func (si *SlotIndex) ResolveSlotsForQuery(query string, topK int) []SlotMatch {
	if si == nil || len(si.Slots) == 0 || strings.TrimSpace(query) == "" {
		return nil
	}
	if topK <= 0 {
		topK = 3
	}
	si.ensureBM25()
	qLower := strings.ToLower(query)
	qNorm := NormalizeSlotKey(query)
	qToks := slotCardTokens(query)
	if len(qToks) == 0 {
		return nil
	}

	N := len(si.Slots)
	avgDL := si.bm25AvgDL
	qQuals := extractQualifiersFromText(query)
	qSubjectSet := make(map[string]bool)
	for _, qt := range qToks {
		if _, isAttr := slotAttrSynonyms[qt]; !isAttr {
			qSubjectSet[qt] = true
		}
	}
	nSubjectToks := len(qSubjectSet)

	// Accumulate BM25 scores strictly across candidate slots touching query postings (O(|postings|)).
	type slotAcc struct {
		bm25        float64
		matched     int
		matchedSubj map[string]bool
	}
	accs := make(map[int]*slotAcc)
	for _, qt := range qToks {
		postings := si.bm25Postings[qt]
		if len(postings) == 0 {
			continue
		}
		dfq := si.bm25DF[qt]
		idf := math.Log(1.0 + (float64(N)-float64(dfq)+0.5)/(float64(dfq)+0.5))
		isSubj := qSubjectSet[qt]
		for _, p := range postings {
			acc := accs[p.slotIdx]
			if acc == nil {
				acc = &slotAcc{}
				accs[p.slotIdx] = acc
			}
			dl := si.bm25DL[p.slotIdx]
			acc.bm25 += idf * (float64(p.tf) * 2.2) / (float64(p.tf) + 1.2*(0.25+0.75*dl/avgDL))
			acc.matched++
			if isSubj {
				if acc.matchedSubj == nil {
					acc.matchedSubj = make(map[string]bool)
				}
				acc.matchedSubj[qt] = true
			}
		}
	}
	// Also check exact explicit key substring hits if query explicitly names a key.
	if idx, ok := si.ByKey[qNorm]; ok {
		if accs[idx] == nil {
			accs[idx] = &slotAcc{}
		}
	}

	var matches []SlotMatch
	for i, acc := range accs {
		sl := si.Slots[i]
		if len(qQuals) > 0 && len(sl.Qualifiers) > 0 && !QualifiersCompatible(qQuals, sl.Qualifiers) {
			continue
		}
		bm25 := acc.bm25
		matched := acc.matched
		exactKeyMatch := !sl.Implicit && (strings.Contains(qLower, strings.ToLower(sl.Key)) || (qNorm != "" && strings.Contains(qNorm, sl.Key)))
		if exactKeyMatch {
			bm25 += 8.0
			matched++
		}
		if nSubjectToks > 0 && !exactKeyMatch {
			if len(acc.matchedSubj) == 0 {
				continue
			}
			if nSubjectToks >= 4 && float64(len(acc.matchedSubj))/float64(nSubjectToks) < 0.25 {
				continue
			}
		}
		if matched == 0 || bm25 < 1.2 {
			continue
		}
		if !sl.Implicit {
			bm25 += 0.25
		}
		conflict := DetectPremiseConflict(query, sl)
		matches = append(matches, SlotMatch{
			Slot:            sl,
			Score:           bm25,
			PremiseConflict: conflict,
		})
	}
	slices.SortFunc(matches, func(a, b SlotMatch) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Slot.Key, b.Slot.Key)
	})
	if len(matches) > topK {
		matches = matches[:topK]
	}
	return matches
}

func extractQualifiersFromText(s string) []string {
	low := strings.ToLower(s)
	set := map[string]bool{}
	for _, w := range slotKeySplitRe.Split(low, -1) {
		if envQualifierWords[w] {
			set[w] = true
		}
	}
	for q := range envQualifierWords {
		if containsNonASCII(q) && strings.Contains(s, q) {
			set[q] = true
		}
	}
	for _, hm := range reHostQualifier.FindAllString(low, -1) {
		set[strings.ToLower(hm)] = true
	}
	return sortedSetKeys(set)
}

func slotCardTokenCounts(text string) map[string]int {
	counts := make(map[string]int)
	for _, t := range slotCardTokens(text) {
		counts[t]++
	}
	return counts
}

func slotCardTokens(text string) []string {
	var out []string
	var cjk []rune
	var asc strings.Builder
	flushCJK := func() {
		if len(cjk) == 1 {
			out = append(out, string(cjk))
		} else if len(cjk) >= 2 {
			full := string(cjk)
			if canon, ok := slotAttrSynonyms[full]; ok {
				out = append(out, canon)
			}
			for i := 0; i < len(cjk)-1; i++ {
				bg := string(cjk[i : i+2])
				if !isTemplateStopword(bg) {
					out = append(out, bg)
					if canon, ok := slotAttrSynonyms[bg]; ok {
						out = append(out, canon)
					}
				}
			}
		}
		cjk = cjk[:0]
	}
	flushAsc := func() {
		if asc.Len() == 0 {
			return
		}
		w := strings.ToLower(asc.String())
		asc.Reset()
		if len(w) < 2 || isTemplateStopword(w) || assocStopwords[w] {
			return
		}
		if canon, ok := slotAttrSynonyms[w]; ok {
			out = append(out, canon)
		}
		out = append(out, w)
	}
	for _, r := range text {
		if r < 128 {
			flushCJK()
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				asc.WriteRune(r)
			} else {
				flushAsc()
			}
		} else if isCJKRune(r) {
			flushAsc()
			if isCJKParticle(r) {
				flushCJK()
			} else {
				cjk = append(cjk, r)
			}
		} else {
			flushAsc()
			flushCJK()
		}
	}
	flushAsc()
	flushCJK()
	return out
}

// --- A5: Fresh-Tail Challenger ---

// FindFreshTailChallenger intersects the slot's core anchor postings in SessionCatalog
// strictly for sessions newer than slot.AsOf (scanning at most 16 sessions, < 20 ms)
// and detects newer user turns asserting a different value than slot.HeadValue.
func (s *Service) FindFreshTailChallenger(h *store.Home, cfg ConfigV3, cat *SessionCatalog, sl Slot) *TurnRef {
	if h == nil || cat == nil || len(cat.Sessions) == 0 || sl.Head == "" || sl.HeadValue == "" {
		return nil
	}
	// Derive search tokens from slot key + template tokens + core anchors + raw head title words.
	var probeTokens []string
	for _, a := range sl.CoreAnchors {
		if _, val, ok := strings.Cut(a, ":"); ok && len(val) >= 2 {
			probeTokens = append(probeTokens, strings.ToLower(val))
		}
	}
	for _, tok := range sl.TemplateTokens {
		if len(tok) >= 2 {
			probeTokens = append(probeTokens, strings.ToLower(tok))
		}
	}
	for _, w := range slotKeySplitRe.Split(strings.ToLower(sl.HeadTitle), -1) {
		w = strings.Trim(w, `"'.,;:!?()[]{}<>`)
		if len(w) >= 2 && !isTemplateStopword(w) && !assocStopwords[w] && !strings.EqualFold(w, sl.HeadValue) {
			probeTokens = append(probeTokens, w)
		}
	}
	if !sl.Implicit {
		for _, p := range slotKeySplitRe.Split(strings.ToLower(sl.Key), -1) {
			if len(p) >= 2 {
				probeTokens = append(probeTokens, p)
			}
		}
	}
	slices.Sort(probeTokens)
	probeTokens = slices.Compact(probeTokens)
	if len(probeTokens) == 0 {
		return nil
	}

	// Score candidate sessions via SessionCatalog inverted token postings (zero disk IO!).
	// On the warm compacted path (metaCat with Tokens==nil), use binary SBSP03 session_postings.bin
	// direct lookup (0.1 ms) instead of parsing 63 MB session_catalog.json!
	sessHits := make(map[int32]int)
	if len(cat.Tokens) > 0 {
		for _, tok := range probeTokens {
			idxPos, ok := slices.BinarySearch(cat.Tokens, tok)
			if !ok || idxPos >= len(cat.Postings) {
				continue
			}
			for _, sIdx := range cat.Postings[idxPos] {
				sessHits[sIdx]++
			}
		}
	} else {
		var binView *binaryPostingsView
		wantGov := cat.GovDigest
		if wantGov == "" {
			wantGov, _ = sessionGovDigestStrict(h, cfg)
		}
		if wantGov != "" && cat.SessionsDigest != "" {
			if v, bErr := readCachedSessionPostingsBin(h, cfg.EntityID, cat.SessionsDigest, wantGov); bErr == nil {
				binView = v
			}
		}
		if binView != nil {
			nSess := len(cat.Sessions)
			for _, tok := range probeTokens {
				if plist, ok := binView.lookupExact(tok, nSess); ok {
					for _, sIdx := range plist {
						sessHits[sIdx]++
					}
				}
			}
		} else {
			// Fallback when binary postings are absent: consider newest sessions after sl.AsOf.
			for sIdx, se := range cat.Sessions {
				if lastT, err := parseFlexibleTime(se.LastTS); err == nil && (sl.AsOf.IsZero() || lastT.After(sl.AsOf)) {
					sessHits[int32(sIdx)] = 1
				}
			}
		}
	}
	if len(sessHits) == 0 {
		return nil
	}

	type candSess struct {
		se    SessionCatalogEntry
		hits  int
		lastT time.Time
	}
	var cands []candSess
	for sIdx, cnt := range sessHits {
		if int(sIdx) >= len(cat.Sessions) {
			continue
		}
		se := cat.Sessions[sIdx]
		lastT, err := parseFlexibleTime(se.LastTS)
		if err != nil {
			continue
		}
		if !sl.AsOf.IsZero() && !lastT.After(sl.AsOf) {
			continue
		}
		cands = append(cands, candSess{se: se, hits: cnt, lastT: lastT})
	}
	if len(cands) == 0 {
		return nil
	}
	slices.SortFunc(cands, func(a, b candSess) int {
		if a.hits != b.hits {
			return b.hits - a.hits
		}
		if b.lastT.After(a.lastT) {
			return 1
		}
		if a.lastT.After(b.lastT) {
			return -1
		}
		return strings.Compare(b.se.SessionID, a.se.SessionID)
	})
	if len(cands) > 12 {
		cands = cands[:12]
	}

	vOpts, err := sessionVerifyOptsForConfigStrict(h, cfg)
	if err != nil {
		return nil
	}
	headValLow := strings.ToLower(strings.TrimSpace(sl.HeadValue))
	var best *TurnRef
	var bestTS time.Time

	for _, c := range cands {
		recs, rErr := LoadCandidateRecordsStrict(h.SessionsRoot(), cfg, []SessionCatalogEntry{c.se}, vOpts)
		if rErr != nil {
			continue
		}
		for _, rec := range recs {
			for _, t := range rec.Parsed.Turns {
				if t.Erased || strings.ToLower(t.Role) != "user" {
					continue
				}
				ts, tErr := parseFlexibleTime(t.Timestamp)
				if tErr != nil || (!sl.AsOf.IsZero() && !ts.After(sl.AsOf)) {
					continue
				}
				turnTpl := ExtractDeclarativeTemplate(t.Content, "")
				if (len(sl.Qualifiers) > 0 || len(turnTpl.Qualifiers) > 0) && !QualifiersCompatible(sl.Qualifiers, turnTpl.Qualifiers) {
					continue
				}
				if !turnTpl.HasAssign && len(turnTpl.Values) == 0 {
					continue
				}
				// Verify turn actually talks about this slot (token overlap >= 0.45 or explicit key mention).
				jac := stringSetJaccard(sl.TemplateTokens, turnTpl.Tokens)
				keyMention := !sl.Implicit && strings.Contains(strings.ToLower(t.Content), strings.ToLower(sl.Key))
				if jac < 0.45 && !keyMention {
					continue
				}
				candVal := strings.TrimSpace(turnTpl.PrimaryVal)
				if candVal == "" && len(turnTpl.Values) > 0 {
					candVal = strings.TrimSpace(turnTpl.Values[0])
				}
				if candVal == "" || strings.EqualFold(candVal, headValLow) {
					continue
				}
				if best == nil || ts.After(bestTS) {
					bestTS = ts
					best = &TurnRef{
						Ref:       t.Ref(),
						Timestamp: t.Timestamp[:min(len(t.Timestamp), 10)],
						Role:      t.Role,
						Quote:     truncateRunes(strings.TrimSpace(t.Content), 48),
						NewValue:  candVal,
					}
				}
			}
		}
	}
	return best
}

// --- A6: Anti-Sycophancy Premise Conflict Check ---

// DetectPremiseConflict checks whether query contains a value literal conflicting with
// slot.HeadValue (either an older folded value from ChainValues or a different value in
// the same literal class like version/port/quoted string).
func DetectPremiseConflict(query string, sl Slot) string {
	if sl.Head == "" || sl.HeadValue == "" || strings.TrimSpace(query) == "" {
		return ""
	}
	qLow := strings.ToLower(query)
	headLow := strings.ToLower(strings.TrimSpace(sl.HeadValue))
	shortID := sl.Head
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	asOf := ""
	if !sl.AsOf.IsZero() {
		asOf = sl.AsOf.Format("2006-01")
	}
	formatMirror := func() string {
		if asOf != "" {
			return fmt.Sprintf("⟂ ledger=%s (%s · %s)", sl.HeadValue, asOf, shortID)
		}
		return fmt.Sprintf("⟂ ledger=%s (%s)", sl.HeadValue, shortID)
	}

	// If query already states the exact current HeadValue, no premise conflict.
	if strings.Contains(qLow, headLow) {
		return ""
	}

	// 1. Check if query mentions any folded historical value in sl.ChainValues.
	for _, oldV := range sl.ChainValues {
		ov := strings.ToLower(strings.TrimSpace(oldV))
		if len(ov) < 2 || ov == headLow {
			continue
		}
		if containsNonASCII(ov) {
			if strings.Contains(qLow, ov) {
				return formatMirror()
			}
		} else if hasASCIIWord(qLow, ov) || strings.Contains(qLow, ov) {
			return formatMirror()
		}
	}

	// 2. Check literal-class mismatch: version, number+unit, bare port/number, or quoted value.
	if reMaskVersion.MatchString(sl.HeadValue) {
		for _, qv := range reMaskVersion.FindAllString(query, -1) {
			if !strings.EqualFold(strings.TrimPrefix(strings.ToLower(qv), "v"), strings.TrimPrefix(headLow, "v")) {
				return formatMirror()
			}
		}
	}
	if m := reNamedVersion.FindStringSubmatch(sl.HeadValue); len(m) == 3 {
		headName := strings.ToLower(m[1])
		headVer := strings.TrimPrefix(strings.ToLower(m[2]), "v")
		for _, qm := range reNamedVersion.FindAllStringSubmatch(query, -1) {
			if len(qm) == 3 && strings.ToLower(qm[1]) == headName {
				qVer := strings.TrimPrefix(strings.ToLower(qm[2]), "v")
				if qVer != headVer {
					return formatMirror()
				}
			}
		}
	}
	if reMaskNumUnit.MatchString(sl.HeadValue) {
		for _, qn := range reMaskNumUnit.FindAllString(query, -1) {
			if !strings.EqualFold(qn, sl.HeadValue) {
				return formatMirror()
			}
		}
	} else if reMaskBareNum.MatchString(sl.HeadValue) && reMaskBareNum.FindString(sl.HeadValue) == strings.TrimSpace(sl.HeadValue) {
		for _, qn := range reMaskBareNum.FindAllString(query, -1) {
			if qn != strings.TrimSpace(sl.HeadValue) {
				return formatMirror()
			}
		}
	}
	return ""
}

// FormatSlotAnswerCard formats a compact v1.1 slot answer card with folded history
// and optional fresh-tail challenger line.
func FormatSlotAnswerCard(sl Slot, premiseMirror string) string {
	var b strings.Builder
	shortID := sl.Head
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	asOf := "unknown"
	if !sl.AsOf.IsZero() {
		asOf = sl.AsOf.Format("2006-01-02")
	}
	mode := "explicit"
	if sl.Implicit {
		mode = "implicit"
	} else if sl.Conf < 1.0 {
		mode = "inferred"
	}
	fmt.Fprintf(&b, "= %s: %s (as-of %s · %s · %s)", sl.Key, sl.HeadValue, asOf, shortID, mode)
	if sl.Split {
		b.WriteString(" ⟂split")
	}
	if len(sl.ChainValues) > 0 {
		limit := min(3, len(sl.ChainValues))
		if sl.InferredFold {
			fmt.Fprintf(&b, "\n  ⊃~ inferred %d: %s", len(sl.ChainValues), strings.Join(sl.ChainValues[:limit], " · "))
		} else {
			fmt.Fprintf(&b, "\n  ⊃ folded %d: %s", len(sl.ChainValues), strings.Join(sl.ChainValues[:limit], " · "))
		}
	}
	if sl.Challenger != nil {
		fmt.Fprintf(&b, "\n  ⟂ challenger %s: %q (unrecorded)", sl.Challenger.Ref, sl.Challenger.Quote)
	}
	if premiseMirror != "" {
		fmt.Fprintf(&b, "\n  %s", premiseMirror)
	}
	return b.String()
}
