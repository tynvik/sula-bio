package bio

import (
	"fmt"
	"math"
	"math/bits"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ShapeCodebookVersion identifies the closed 36-primitive uint64 structural codebook (v1.1).
const ShapeCodebookVersion = "shape@1"

// ShapePrimitives lists the exact 36 domain-independent structural primitives
// across 6 families (6 × 6 = 36), mapped to bit positions 0..35 in uint64.
var ShapePrimitives = [36]string{
	// 0..5: Topology & Boundary (拓扑与边界)
	"single-point",
	"shared-mutable",
	"hidden-coupling",
	"boundary-erosion",
	"indirection-tax",
	"copy-divergence",
	// 6..11: Time & Scale (时间与尺度)
	"ordering-race",
	"feedback-lag",
	"slow-accumulation",
	"staleness",
	"irreversible-step",
	"scale-threshold",
	// 12..17: Cognition & Truth (认知与真相)
	"hidden-assumption",
	"silent-default",
	"proxy-metric",
	"unobserved-state",
	"name-reality-gap",
	"false-confirmation",
	// 18..23: Agency & Game Theory (主体与博弈)
	"ownership-gap",
	"misaligned-incentive",
	"asymmetric-goodwill",
	"premise-manipulation",
	"sunk-cost-lock",
	"overcommitment",
	// 24..29: Evolution & Migration (演进与迁移)
	"partial-migration",
	"version-skew",
	"fix-displaces",
	"environment-drift",
	"workaround-ossified",
	"deferred-cost",
	// 30..35: Dynamics & Loops (动力与回路)
	"cascade",
	"oscillation",
	"lock-in",
	"runaway-loop",
	"slack-removal",
	"echo-amplification",
}

var (
	shapePrimitiveBit map[string]uint
	shapeExtPattern   = regexp.MustCompile(`^x-[a-z0-9][a-z0-9-]{0,37}$`)
)

func init() {
	shapePrimitiveBit = make(map[string]uint, len(ShapePrimitives))
	for i, slug := range ShapePrimitives {
		shapePrimitiveBit[slug] = uint(i)
	}
}

// ShapeCode encodes structural primitives as dual 64-bit bitmaps (Has & Avoid)
// plus optional ledger-local x-<slug> extensions (weighted 0.5x).
type ShapeCode struct {
	Has      uint64   `json:"has,omitempty"`
	Avoid    uint64   `json:"avoid,omitempty"`
	ExtHas   []string `json:"ext_has,omitempty"`
	ExtAvoid []string `json:"ext_avoid,omitempty"`
}

// IsEmpty reports whether no Has or Avoid primitives are set.
func (sc ShapeCode) IsEmpty() bool {
	return sc.Has == 0 && sc.Avoid == 0 && len(sc.ExtHas) == 0 && len(sc.ExtAvoid) == 0
}

// HasSlugs returns sorted canonical Has primitive slugs (including x-* extensions).
func (sc ShapeCode) HasSlugs() []string {
	var out []string
	m := sc.Has
	for m != 0 {
		b := uint(bits.TrailingZeros64(m))
		if int(b) < len(ShapePrimitives) {
			out = append(out, ShapePrimitives[b])
		}
		m &= m - 1
	}
	out = append(out, sc.ExtHas...)
	slices.Sort(out)
	return slices.Compact(out)
}

// AvoidSlugs returns sorted canonical Avoid primitive slugs (prefixed with "!").
func (sc ShapeCode) AvoidSlugs() []string {
	var out []string
	m := sc.Avoid
	for m != 0 {
		b := uint(bits.TrailingZeros64(m))
		if int(b) < len(ShapePrimitives) {
			out = append(out, "!"+ShapePrimitives[b])
		}
		m &= m - 1
	}
	for _, x := range sc.ExtAvoid {
		out = append(out, "!"+x)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// AllSlugs returns all canonical Has and !Avoid slugs sorted deterministically.
func (sc ShapeCode) AllSlugs() []string {
	out := append(sc.HasSlugs(), sc.AvoidSlugs()...)
	slices.Sort(out)
	return slices.Compact(out)
}

// ValidateShapeSlug validates a single Shape@1 slug (optional leading '!' for Avoid,
// followed by a canonical primitive or x-<slug> ledger-local extension).
func ValidateShapeSlug(raw string) (canon string, bit uint, isAvoid bool, isExt bool, err error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", 0, false, false, fail(ErrInvalidRequest, "empty shape slug")
	}
	if strings.HasPrefix(s, "!") {
		isAvoid = true
		s = strings.TrimPrefix(s, "!")
	}
	if b, ok := shapePrimitiveBit[s]; ok {
		if isAvoid {
			return "!" + s, b, true, false, nil
		}
		return s, b, false, false, nil
	}
	if shapeExtPattern.MatchString(s) {
		if isAvoid {
			return "!" + s, 0, true, true, nil
		}
		return s, 0, false, true, nil
	}
	return "", 0, false, false, fail(ErrInvalidRequest, fmt.Sprintf("unknown shape@1 primitive %q (expected one of 36 shape@1 slugs, optional leading '!', or x-<slug>)", raw))
}

// ParseShapeSlugs validates and compiles a slice of text slugs into canonical slugs and ShapeCode.
func ParseShapeSlugs(raw []string) ([]string, ShapeCode, error) {
	if len(raw) == 0 {
		return nil, ShapeCode{}, nil
	}
	var sc ShapeCode
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if strings.TrimSpace(item) == "" {
			continue
		}
		canon, b, isAvoid, isExt, err := ValidateShapeSlug(item)
		if err != nil {
			return nil, ShapeCode{}, err
		}
		if seen[canon] {
			continue
		}
		seen[canon] = true
		out = append(out, canon)
		if isExt {
			bare := strings.TrimPrefix(canon, "!")
			if isAvoid {
				sc.ExtAvoid = append(sc.ExtAvoid, bare)
			} else {
				sc.ExtHas = append(sc.ExtHas, bare)
			}
		} else {
			if isAvoid {
				sc.Avoid |= uint64(1) << b
			} else {
				sc.Has |= uint64(1) << b
			}
		}
	}
	slices.Sort(out)
	slices.Sort(sc.ExtHas)
	sc.ExtHas = slices.Compact(sc.ExtHas)
	slices.Sort(sc.ExtAvoid)
	sc.ExtAvoid = slices.Compact(sc.ExtAvoid)
	return out, sc, nil
}

// CompileShapeSlugsLossy compiles valid slugs while silently ignoring unknown ones
// (for tolerant read-path loading of historical/future records).
func CompileShapeSlugsLossy(raw []string) ShapeCode {
	var sc ShapeCode
	for _, item := range raw {
		canon, b, isAvoid, isExt, err := ValidateShapeSlug(item)
		if err != nil {
			continue
		}
		if isExt {
			bare := strings.TrimPrefix(canon, "!")
			if isAvoid {
				sc.ExtAvoid = append(sc.ExtAvoid, bare)
			} else {
				sc.ExtHas = append(sc.ExtHas, bare)
			}
		} else if isAvoid {
			sc.Avoid |= uint64(1) << b
		} else {
			sc.Has |= uint64(1) << b
		}
	}
	slices.Sort(sc.ExtHas)
	sc.ExtHas = slices.Compact(sc.ExtHas)
	slices.Sort(sc.ExtAvoid)
	sc.ExtAvoid = slices.Compact(sc.ExtAvoid)
	return sc
}

// ParseLawAvoidShapes extracts explicit !primitive tokens written inside a standing law's text.
func ParseLawAvoidShapes(lawText string) ShapeCode {
	var sc ShapeCode
	for _, tok := range strings.Fields(lawText) {
		clean := strings.Trim(tok, ".,;:()[]{}<>\"'「」『』`")
		if !strings.HasPrefix(clean, "!") {
			continue
		}
		if _, b, isAvoid, isExt, err := ValidateShapeSlug(clean); err == nil && isAvoid {
			if isExt {
				sc.ExtAvoid = append(sc.ExtAvoid, strings.TrimPrefix(strings.ToLower(clean), "!"))
			} else {
				sc.Avoid |= uint64(1) << b
			}
		}
	}
	slices.Sort(sc.ExtAvoid)
	sc.ExtAvoid = slices.Compact(sc.ExtAvoid)
	return sc
}

// shapeCueRule maps multilingual lexical hints to Shape@1 primitives for weak echo proposals.
type shapeCueRule struct {
	bit  uint
	cues []string
}

// ~200 multilingual cues covering all 36 Shape@1 primitives (English + Chinese).
var shapeCueLexicon = []shapeCueRule{
	{0, []string{"single point", "spof", "bottleneck", "sole owner", "单点", "唯一入口", "唯一节点", "单点故障"}},
	{1, []string{"shared mutable", "global state", "shared state", "concurrent write", "共享可变", "全局可变", "共享状态", "竞争写"}},
	{2, []string{"hidden coupling", "implicit dependency", "tightly coupled", "side effect", "隐式耦合", "暗中依赖", "隐性耦合", "强耦合"}},
	{3, []string{"boundary erosion", "layer leak", "scope creep", "abstraction leak", "边界侵蚀", "越界", "职责蔓延", "边界模糊"}},
	{4, []string{"indirection", "wrapper", "abstraction tax", "middleman", "过度封装", "间接税", "层层代理", "套娃"}},
	{5, []string{"copy divergence", "duplicate copy", "out of sync", "mirror drift", "副本漂移", "双份拷贝", "同步漂移", "两份配置"}},
	{6, []string{"race condition", "ordering race", "toctou", "out of order", "data race", "竞态", "时序竞争", "乱序", "并发竞争"}},
	{7, []string{"feedback lag", "delayed feedback", "high latency", "latency spike", "stale metric", "反馈滞后", "延迟反馈", "滞后"}},
	{8, []string{"slow accumulation", "memory leak", "debt pileup", "gradual buildup", "缓慢累积", "日积月累", "逐步堆积", "技术债堆积"}},
	{9, []string{"stale", "staleness", "outdated cache", "expired", "dirty read", "陈旧", "过期", "缓存过期", "脏读"}},
	{10, []string{"irreversible", "no rollback", "destructive", "drop table", "rm -rf", "不可逆", "无法回滚", "不可撤销", "破坏性变更"}},
	{11, []string{"scale threshold", "o(n^2)", "quadratic", "hit limit", "quota limit", "规模阈值", "量级拐点", "膨胀崩溃", "性能拐点"}},
	{12, []string{"hidden assumption", "unverified assumption", "false assumption", "unverified premise", "took for granted", "隐含假设", "默认假设", "想当然", "隐性前提"}},
	{13, []string{"silent default", "fallback silently", "implicit default", "zero value", "静默默认", "隐式默认", "悄悄回退", "默认行为"}},
	{14, []string{"proxy metric", "goodhart", "vanity metric", "surrogate", "代理指标", "表面指标", "唯指标论"}},
	{15, []string{"unobserved", "blind spot", "no telemetry", "silent failure", "swallowed error", "未观测", "黑盒状态", "静默失败", "吞掉错误"}},
	{16, []string{"name reality", "misleading name", "outdated doc", "doc drift", "名实不符", "挂羊头", "文档过期", "命名误导"}},
	{17, []string{"false confirmation", "false positive", "green test", "mock hides", "虚假确认", "假绿", "误报通过", "空跑通过"}},
	{18, []string{"ownership gap", "nobody owns", "orphaned", "unowned", "权责真空", "无人认领", "三不管", "归属不清"}},
	{19, []string{"misaligned incentive", "perverse incentive", "metric gaming", "激励错位", "利益冲突", "动机背离"}},
	{20, []string{"asymmetric goodwill", "one-sided trust", "free rider", "善意不对等", "单向付出", "信任透支"}},
	{21, []string{"premise manipulation", "loaded question", "moving goalpost", "sycophancy", "前提操纵", "偷换前提", "诱导前提", "顺从误导"}},
	{22, []string{"sunk cost", "too invested", "already spent", "沉没成本", "舍不得放弃", "路径依赖"}},
	{23, []string{"overcommit", "overcommitment", "burnout", "promise too much", "过度承诺", "精力透支", "承诺透支", "超负荷", "承诺过多"}},
	{24, []string{"partial migration", "half migrated", "dual stack", "unfinished migration", "半途迁移", "部分迁移", "迁移未完", "双轨遗留"}},
	{25, []string{"version skew", "incompatible version", "protocol mismatch", "abi mismatch", "版本偏移", "版本不兼容", "协议错配"}},
	{26, []string{"fix displaces", "whack-a-mole", "shifted the bug", "regression elsewhere", "按葫芦起瓢", "拆东墙补西墙", "修复转移问题"}},
	{27, []string{"environment drift", "works on my machine", "staging vs prod", "env mismatch", "环境漂移", "本地正常线上挂", "环境不一致"}},
	{28, []string{"workaround", "temporary hack", "repeated hotfix", "band-aid", "权宜固化", "临时方案变永久", "补丁堆叠", "临时绕过"}},
	{29, []string{"deferred cost", "kick the can", "tech debt", "pay later", "延迟代价", "赊账", "先欠着", "透支未来"}},
	{30, []string{"cascading", "cascade failure", "cascading failure", "avalanche", "domino", "级联", "雪崩", "连锁故障", "多米诺"}},
	{31, []string{"oscillation", "flapping", "ping-pong", "thrashing", "震荡", "反复横跳", "来回抖动", "摆动"}},
	{32, []string{"lock-in", "vendor lock", "trapped", "cannot exit", "锁定", "厂商绑定", "生态锁死"}},
	{33, []string{"runaway", "infinite loop", "retry storm", "positive feedback", "失控回路", "重试风暴", "死循环", "正反馈失控"}},
	{34, []string{"slack removal", "no buffer", "zero headroom", "100% utilization", "去冗余", "无缓冲", "打满余量", "零余量"}},
	{35, []string{"echo chamber", "echo amplification", "self-reinforcing", "circular citation", "回音放大", "回音壁", "循环引用", "自我强化"}},
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

// matchShapeCue performs strict ASCII word-boundary matching for ASCII cues
// (preventing e.g. "stale" from matching "stalemate") and substring matching
// for CJK / non-ASCII cues.
func matchShapeCue(lowText, cue string) bool {
	if cue == "" || lowText == "" {
		return false
	}
	if containsNonASCII(cue) {
		return strings.Contains(lowText, cue)
	}
	needLeft := isASCIIWordByte(cue[0])
	needRight := isASCIIWordByte(cue[len(cue)-1])
	for off := 0; off+len(cue) <= len(lowText); {
		rel := strings.Index(lowText[off:], cue)
		if rel < 0 {
			return false
		}
		idx := off + rel
		end := idx + len(cue)
		leftOK := !needLeft || idx == 0 || !isASCIIWordByte(lowText[idx-1])
		rightOK := !needRight || end == len(lowText) || !isASCIIWordByte(lowText[end])
		if leftOK && rightOK {
			return true
		}
		off = idx + 1
	}
	return false
}

// SuggestShapesFromText returns up to maxOut weak Shape@1 primitive suggestions
// from free text using the built-in ~200 multilingual cue lexicon.
func SuggestShapesFromText(text string, maxOut int) []string {
	if maxOut <= 0 {
		maxOut = 3
	}
	low := strings.ToLower(text)
	if strings.TrimSpace(low) == "" {
		return nil
	}
	type hit struct {
		slug  string
		score int
	}
	var hits []hit
	for _, rule := range shapeCueLexicon {
		score := 0
		for _, cue := range rule.cues {
			if matchShapeCue(low, cue) {
				score++
			}
		}
		if score > 0 {
			hits = append(hits, hit{slug: ShapePrimitives[rule.bit], score: score})
		}
	}
	if len(hits) == 0 {
		return nil
	}
	slices.SortFunc(hits, func(a, b hit) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(a.slug, b.slug)
	})
	if len(hits) > maxOut {
		hits = hits[:maxOut]
	}
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.slug
	}
	return out
}

// IsShapeResonanceKind reports whether an entry kind participates in Shape@1
// cross-domain structural resonance (event/correction/decision/reflection/incident/boundary).
func IsShapeResonanceKind(kind string) bool {
	switch kind {
	case "event", "correction", "decision", "reflection", "incident", "boundary":
		return true
	default:
		return false
	}
}

// EnumerateShapeSubsets enumerates all 2-bit (T2) and 3-bit (T3) subset masks of a uint64 bitmap.
// Caps bit enumeration at the first 10 active bits to guarantee bounded O(1) cost.
func EnumerateShapeSubsets(mask uint64) (t2 []uint64, t3 []uint64) {
	if bits.OnesCount64(mask) < 2 {
		return nil, nil
	}
	var pos [10]uint
	n := 0
	m := mask
	for m != 0 && n < len(pos) {
		b := uint(bits.TrailingZeros64(m))
		pos[n] = b
		n++
		m &= m - 1
	}
	t2 = make([]uint64, 0, n*(n-1)/2)
	for i := 0; i < n; i++ {
		bi := uint64(1) << pos[i]
		for j := i + 1; j < n; j++ {
			bij := bi | (uint64(1) << pos[j])
			t2 = append(t2, bij)
			for k := j + 1; k < n; k++ {
				t3 = append(t3, bij|(uint64(1)<<pos[k]))
			}
		}
	}
	return t2, t3
}

// ShapeIndex stores compiled Shape@1 bitmaps, T2/T3 subset IDF weights, and the
// Corpus-Adaptive IDF Resonance Threshold (99.9th percentile empirical calibration).
type ShapeIndex struct {
	N             int                  `json:"n"`
	Entries       map[string]ShapeCode `json:"entries,omitempty"` // entryID -> effective ShapeCode
	BitDF         [36]int              `json:"bit_df,omitempty"`
	T2DF          map[uint64]int       `json:"t2_df,omitempty"`
	T3DF          map[uint64]int       `json:"t3_df,omitempty"`
	ExtDF         map[string]int       `json:"ext_df,omitempty"`
	NullThreshold float64              `json:"null_threshold"`
}

// ShapeMatch describes a significant structural resonance hit for a query shape.
type ShapeMatch struct {
	EntryID     string
	Score       float64
	NormScore   float64 // normalized to [0, 1] relative to max possible / threshold
	SharedSlugs []string
	SharedBits  int
}

// ShapeMirror describes a cross-domain, cross-time isomorphic loop (`↻ 同形回路`).
type ShapeMirror struct {
	EntryA      string   `json:"entry_a"`
	EntryB      string   `json:"entry_b"`
	TitleA      string   `json:"title_a"`
	TitleB      string   `json:"title_b"`
	TimeA       string   `json:"time_a,omitempty"`
	TimeB       string   `json:"time_b,omitempty"`
	SpanDays    int      `json:"span_days"`
	Score       float64  `json:"score"`
	SharedSlugs []string `json:"shared_slugs"`
	Jaccard     float64  `json:"jaccard"`
}

// BlindspotLift captures a primitive with lift >= 2.0 and n >= 3 in correction/incident entries.
type BlindspotLift struct {
	Primitive  string  `json:"primitive"`
	Lift       float64 `json:"lift"`
	IncidentN  int     `json:"incident_n"`
	CorpusN    int     `json:"corpus_n"`
}

// BuildShapeIndex builds IDF tables and computes the deterministic Corpus-Adaptive
// IDF Resonance Threshold across all effective resonance-eligible shaped entries.
func BuildShapeIndex(entityID string, entries []EntryV4, effectiveShapes map[string]ShapeCode) *ShapeIndex {
	si := &ShapeIndex{
		Entries: make(map[string]ShapeCode),
		T2DF:    make(map[uint64]int),
		T3DF:    make(map[uint64]int),
		ExtDF:   make(map[string]int),
	}
	var bitCounts []int
	for _, e := range entries {
		if e.Erased || e.Kind == "amend" {
			continue
		}
		sc, ok := effectiveShapes[e.ID]
		if !ok {
			sc = CompileShapeSlugsLossy(e.Shape)
		}
		if sc.IsEmpty() {
			continue
		}
		si.Entries[e.ID] = sc
		if !IsShapeResonanceKind(e.Kind) {
			continue
		}
		pc := bits.OnesCount64(sc.Has)
		if pc == 0 && len(sc.ExtHas) == 0 {
			continue
		}
		si.N++
		if pc > 0 {
			bitCounts = append(bitCounts, pc)
		}
		m := sc.Has
		for m != 0 {
			b := uint(bits.TrailingZeros64(m))
			if int(b) < 36 {
				si.BitDF[b]++
			}
			m &= m - 1
		}
		t2, t3 := EnumerateShapeSubsets(sc.Has)
		for _, sub := range t2 {
			si.T2DF[sub]++
		}
		for _, sub := range t3 {
			si.T3DF[sub]++
		}
		for _, ext := range sc.ExtHas {
			si.ExtDF[ext]++
		}
	}
	si.NullThreshold = si.calibrateNullThreshold(entityID, bitCounts)
	return si
}

func (si *ShapeIndex) idf(df int) float64 {
	n := max(si.N, 10)
	return math.Log(float64(n+1) / float64(df+1))
}

// Score computes S(q, e) = Σ_{τ∈T3(q∧e)} idf(τ) + 0.25·Σ_{π∈T2(q∧e)} idf(π) + 0.5·extOverlap.
func (si *ShapeIndex) Score(q, e ShapeCode) float64 {
	if si == nil {
		return 0
	}
	shared := q.Has & e.Has
	score := 0.0
	if bits.OnesCount64(shared) >= 2 {
		t2, t3 := EnumerateShapeSubsets(shared)
		for _, sub := range t3 {
			score += si.idf(si.T3DF[sub])
		}
		for _, sub := range t2 {
			score += 0.25 * si.idf(si.T2DF[sub])
		}
	}
	if len(q.ExtHas) > 0 && len(e.ExtHas) > 0 {
		for _, qe := range q.ExtHas {
			if slices.Contains(e.ExtHas, qe) {
				score += 0.5 * si.idf(si.ExtDF[qe])
			}
		}
	}
	return score
}

// splitmix64 is a fast deterministic PRNG for reproducible null-hypothesis calibration.
func splitmix64(state *uint64) uint64 {
	*state += 0x9e3779b97f4a7c15
	z := *state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (si *ShapeIndex) calibrateNullThreshold(entityID string, bitCounts []int) float64 {
	// Baseline T2 floor: 2-bit-only overlap must never cross resonance threshold.
	baseT2Floor := 0.25*si.idf(0) + 0.50
	if si.N < 2 || len(bitCounts) == 0 {
		return max(baseT2Floor, 2.0)
	}
	// Build marginal cumulative weights across the 36 primitives (Laplace smoothed).
	var cdf [36]int
	totalW := 0
	for i := 0; i < 36; i++ {
		w := si.BitDF[i] + 1
		totalW += w
		cdf[i] = totalW
	}

	var seed uint64 = 0x51a7e101 ^ uint64(si.N)*0x9e3779b9
	for i := 0; i < len(entityID); i++ {
		seed = seed*131 + uint64(entityID[i])
	}

	sampleMask := func() uint64 {
		k := bitCounts[int(splitmix64(&seed)%uint64(len(bitCounts)))]
		if k < 2 {
			k = 2
		}
		if k > 5 {
			k = 5
		}
		var mask uint64
		for tries := 0; bits.OnesCount64(mask) < k && tries < 64; tries++ {
			r := int(splitmix64(&seed)%uint64(totalW)) + 1
			// Binary search cdf.
			lo, hi := 0, 35
			for lo < hi {
				mid := (lo + hi) / 2
				if cdf[mid] >= r {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			mask |= uint64(1) << uint(lo)
		}
		return mask
	}

	const numSamples = 10000
	scores := make([]float64, numSamples)
	for i := 0; i < numSamples; i++ {
		a := ShapeCode{Has: sampleMask()}
		b := ShapeCode{Has: sampleMask()}
		scores[i] = si.Score(a, b)
	}
	slices.Sort(scores)
	// 99.9th percentile Corpus-Adaptive IDF Resonance Threshold.
	p999Idx := int(float64(numSamples) * 0.999)
	if p999Idx >= numSamples {
		p999Idx = numSamples - 1
	}
	p999 := scores[p999Idx]
	// Ensure 2-bit-only accidental matches are always below threshold while
	// genuine 3+ rare-primitive matches pass cleanly.
	minReq := 0.25*si.idf(0) + 0.50
	// Cap threshold at a 3-bit match of average IDF so true 3-bit isomorphisms survive even under skewed marginals.
	avgT3 := si.idf(max(1, si.N/20)) + 0.75*si.idf(max(1, si.N/10))
	thr := max(p999, minReq)
	if thr > avgT3*0.95 && avgT3 > minReq {
		thr = avgT3 * 0.95
	}
	return thr
}

// QueryResonance finds up to topK entries whose Shape@1 structural similarity exceeds
// the Corpus-Adaptive IDF Resonance Threshold (restricted to resonance-eligible kinds).
func (si *ShapeIndex) QueryResonance(q ShapeCode, entries []EntryV4, excludeIDs map[string]bool, topK int) []ShapeMatch {
	if si == nil || (bits.OnesCount64(q.Has) < 2 && len(q.ExtHas) == 0) {
		return nil
	}
	if topK <= 0 {
		topK = 5
	}
	var matches []ShapeMatch
	maxScore := 0.0
	for _, e := range entries {
		if e.Erased || e.Kind == "amend" || !IsShapeResonanceKind(e.Kind) || excludeIDs[e.ID] {
			continue
		}
		sc, ok := si.Entries[e.ID]
		if !ok {
			continue
		}
		sharedBits := bits.OnesCount64(q.Has & sc.Has)
		// Require >= 3 shared core bits, or >= 2 shared core bits + shared extension.
		sharedExt := 0
		for _, qx := range q.ExtHas {
			if slices.Contains(sc.ExtHas, qx) {
				sharedExt++
			}
		}
		if sharedBits < 3 && !(sharedBits >= 2 && sharedExt >= 1) {
			continue
		}
		s := si.Score(q, sc)
		if s < si.NullThreshold {
			continue
		}
		if s > maxScore {
			maxScore = s
		}
		sharedSC := ShapeCode{Has: q.Has & sc.Has}
		for _, qx := range q.ExtHas {
			if slices.Contains(sc.ExtHas, qx) {
				sharedSC.ExtHas = append(sharedSC.ExtHas, qx)
			}
		}
		matches = append(matches, ShapeMatch{
			EntryID:     e.ID,
			Score:       s,
			SharedSlugs: sharedSC.HasSlugs(),
			SharedBits:  sharedBits,
		})
	}
	if len(matches) == 0 {
		return nil
	}
	slices.SortFunc(matches, func(a, b ShapeMatch) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.EntryID, b.EntryID)
	})
	if len(matches) > topK {
		matches = matches[:topK]
	}
	denom := max(maxScore, si.NullThreshold)
	for i := range matches {
		matches[i].NormScore = min(1.0, matches[i].Score/denom)
	}
	return matches
}

// QuerySoftResonance provides a conservative lexical-cue Shape@1 fallback for untagged
// legacy ledgers where entries lack explicit shape tags. Returns NormScore capped <= 0.65
// so it acts strictly as positive structural reinforcement without washing out exact cues.
func QuerySoftResonance(q ShapeCode, entries []EntryV4, excludeIDs map[string]bool, topK int) []ShapeMatch {
	qBits := bits.OnesCount64(q.Has)
	if qBits == 0 {
		return nil
	}
	if topK <= 0 {
		topK = 5
	}
	minBits := 2
	if qBits == 1 {
		minBits = 1
	}
	var activeRules []shapeCueRule
	for _, rule := range shapeCueLexicon {
		if q.Has&(uint64(1)<<rule.bit) != 0 {
			activeRules = append(activeRules, rule)
		}
	}
	if len(activeRules) == 0 {
		return nil
	}
	var matches []ShapeMatch
	for _, e := range entries {
		if e.Erased || e.Kind == "amend" || !IsShapeResonanceKind(e.Kind) || excludeIDs[e.ID] {
			continue
		}
		low := strings.ToLower(e.Title + " " + LimitUTF8(e.Body, 1024))
		matchedBits := 0
		totalCueHits := 0
		var sharedSlugs []string
		for _, rule := range activeRules {
			ruleHits := 0
			for _, cue := range rule.cues {
				if matchShapeCue(low, cue) {
					ruleHits++
				}
			}
			if ruleHits > 0 {
				matchedBits++
				totalCueHits += ruleHits
				sharedSlugs = append(sharedSlugs, ShapePrimitives[rule.bit])
			}
		}
		if matchedBits < minBits || (qBits == 1 && totalCueHits < 2) {
			continue
		}
		sc := float64(matchedBits)*1.5 + float64(min(totalCueHits, 4))*0.25
		norm := min(0.65, 0.25+0.40*(float64(matchedBits)/float64(max(1, qBits))))
		matches = append(matches, ShapeMatch{
			EntryID:     e.ID,
			Score:       sc,
			NormScore:   norm,
			SharedSlugs: sharedSlugs,
			SharedBits:  matchedBits,
		})
	}
	if len(matches) == 0 {
		return nil
	}
	slices.SortFunc(matches, func(a, b ShapeMatch) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.EntryID, b.EntryID)
	})
	if len(matches) > topK {
		matches = matches[:topK]
	}
	return matches
}

// VoteShapeFromSeeds computes a zero-cooperation fallback query ShapeCode by voting
// across the top-5 lexical seed entries (keeping any bit shared by >= 2 seeds).
func (si *ShapeIndex) VoteShapeFromSeeds(seedEntryIDs []string) ShapeCode {
	if si == nil || len(seedEntryIDs) < 2 {
		return ShapeCode{}
	}
	limit := min(5, len(seedEntryIDs))
	var votes [36]int
	extVotes := map[string]int{}
	for i := 0; i < limit; i++ {
		sc, ok := si.Entries[seedEntryIDs[i]]
		if !ok {
			continue
		}
		m := sc.Has
		for m != 0 {
			b := uint(bits.TrailingZeros64(m))
			if int(b) < 36 {
				votes[b]++
			}
			m &= m - 1
		}
		for _, ext := range sc.ExtHas {
			extVotes[ext]++
		}
	}
	var out ShapeCode
	for b, c := range votes {
		if c >= 2 {
			out.Has |= uint64(1) << uint(b)
		}
	}
	for ext, c := range extVotes {
		if c >= 2 {
			out.ExtHas = append(out.ExtHas, ext)
		}
	}
	slices.Sort(out.ExtHas)
	return out
}

// anchorJaccard computes Jaccard similarity over content anchors (excluding topic/tag).
func anchorJaccard(a, b []string) float64 {
	setA := make(map[string]bool, len(a))
	for _, x := range a {
		if strings.HasPrefix(x, "topic:") || strings.HasPrefix(x, "tag:") {
			continue
		}
		setA[x] = true
	}
	setB := make(map[string]bool, len(b))
	for _, x := range b {
		if strings.HasPrefix(x, "topic:") || strings.HasPrefix(x, "tag:") {
			continue
		}
		setB[x] = true
	}
	if len(setA) == 0 && len(setB) == 0 {
		return 0
	}
	inter := 0
	for k := range setA {
		if setB[k] {
			inter++
		}
	}
	union := len(setA) + len(setB) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// entryEffectiveTime returns the effective timestamp prioritizing valid_from > event_time > recorded_at.
func entryEffectiveTime(e EntryV4) time.Time {
	if e.ValidFrom != "" {
		if t, err := parseFlexibleTime(e.ValidFrom); err == nil {
			return t
		}
	}
	if e.EventTime.Time != "" && e.EventTime.Precision != "unknown" && e.EventTime.Basis != "unknown" {
		if t, err := parseFlexibleTime(e.EventTime.Time); err == nil {
			return t
		}
	}
	if e.RecordedAt != "" {
		if t, err := parseFlexibleTime(e.RecordedAt); err == nil {
			return t
		}
	}
	return time.Time{}
}

func parse2Digits(s string, i int) (int, bool) {
	a, b := s[i], s[i+1]
	if a < '0' || a > '9' || b < '0' || b > '9' {
		return 0, false
	}
	return int(a-'0')*10 + int(b-'0'), true
}

func parseFlexibleTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty time")
	}
	// Fast zero-alloc path for canonical 20-byte RFC3339 UTC ("YYYY-MM-DDTHH:MM:SSZ").
	if len(s) == 20 && s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' && s[16] == ':' && s[19] == 'Z' {
		yHi, ok1 := parse2Digits(s, 0)
		yLo, ok2 := parse2Digits(s, 2)
		mon, ok3 := parse2Digits(s, 5)
		day, ok4 := parse2Digits(s, 8)
		hr, ok5 := parse2Digits(s, 11)
		min, ok6 := parse2Digits(s, 14)
		sec, ok7 := parse2Digits(s, 17)
		if ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 &&
			mon >= 1 && mon <= 12 && day >= 1 && day <= 31 && hr <= 23 && min <= 59 && sec <= 59 {
			t := time.Date(yHi*100+yLo, time.Month(mon), day, hr, min, sec, 0, time.UTC)
			if int(t.Month()) == mon && t.Day() == day {
				return t, nil
			}
		}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	if len(s) == 10 {
		if t, err := time.Parse("2006-01-02", s); err == nil {
			return t.UTC(), nil
		}
	}
	if len(s) == 7 {
		if t, err := time.Parse("2006-01", s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid time %q", raw)
}

// FindIsomorphicMirrors detects cross-domain, cross-time isomorphic loops:
// significant Shape@1 match (S >= NullThreshold, >= 3 shared bits),
// anchor Jaccard < 0.1, and time span > minSpanDays (default 90; 180 for tension recurrence).
func (si *ShapeIndex) FindIsomorphicMirrors(entries []EntryV4, minSpanDays, maxOut int) []ShapeMirror {
	if si == nil || si.N < 2 {
		return nil
	}
	if minSpanDays <= 0 {
		minSpanDays = 90
	}
	if maxOut <= 0 {
		maxOut = 3
	}
	type shapedRec struct {
		e       EntryV4
		sc      ShapeCode
		ts      time.Time
		anchors []string
	}
	var list []shapedRec
	for _, e := range entries {
		if e.Erased || e.Kind == "amend" || !IsShapeResonanceKind(e.Kind) {
			continue
		}
		sc, ok := si.Entries[e.ID]
		if !ok || bits.OnesCount64(sc.Has) < 3 {
			continue
		}
		list = append(list, shapedRec{
			e:       e,
			sc:      sc,
			ts:      entryEffectiveTime(e),
			anchors: ExtractEntryAnchors(e),
		})
	}
	var mirrors []ShapeMirror
	for i := 0; i < len(list); i++ {
		for j := i + 1; j < len(list); j++ {
			a, b := list[i], list[j]
			if bits.OnesCount64(a.sc.Has&b.sc.Has) < 3 {
				continue
			}
			score := si.Score(a.sc, b.sc)
			if score < si.NullThreshold {
				continue
			}
			if a.ts.IsZero() || b.ts.IsZero() {
				continue
			}
			span := int(math.Abs(b.ts.Sub(a.ts).Hours()) / 24.0)
			if span <= minSpanDays {
				continue
			}
			jac := anchorJaccard(a.anchors, b.anchors)
			if jac >= 0.1 {
				continue
			}
			// Order older -> newer.
			oldR, newR := a, b
			if b.ts.Before(a.ts) {
				oldR, newR = b, a
			}
			shared := ShapeCode{Has: oldR.sc.Has & newR.sc.Has}
			mirrors = append(mirrors, ShapeMirror{
				EntryA:      oldR.e.ID,
				EntryB:      newR.e.ID,
				TitleA:      oldR.e.Title,
				TitleB:      newR.e.Title,
				TimeA:       oldR.ts.Format("2006-01"),
				TimeB:       newR.ts.Format("2006-01"),
				SpanDays:    span,
				Score:       score,
				SharedSlugs: shared.HasSlugs(),
				Jaccard:     jac,
			})
		}
	}
	if len(mirrors) == 0 {
		return nil
	}
	slices.SortFunc(mirrors, func(a, b ShapeMirror) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		if a.SpanDays != b.SpanDays {
			return b.SpanDays - a.SpanDays
		}
		return strings.Compare(a.EntryA+a.EntryB, b.EntryA+b.EntryB)
	})
	if len(mirrors) > maxOut {
		mirrors = mirrors[:maxOut]
	}
	return mirrors
}

// ComputeBlindspotFingerprint finds primitives whose frequency in correction/incident
// entries has lift >= 2.0 relative to the overall shaped corpus and count n >= 3.
func (si *ShapeIndex) ComputeBlindspotFingerprint(entries []EntryV4, maxOut int) []BlindspotLift {
	if si == nil || si.N < 4 {
		return nil
	}
	if maxOut <= 0 {
		maxOut = 3
	}
	var incCount [36]int
	totalInc := 0
	var allCount [36]int
	totalAll := 0
	for _, e := range entries {
		if e.Erased || e.Kind == "amend" {
			continue
		}
		sc, ok := si.Entries[e.ID]
		if !ok || sc.Has == 0 {
			continue
		}
		totalAll++
		isInc := e.Kind == "incident" || e.Kind == "correction"
		if isInc {
			totalInc++
		}
		m := sc.Has
		for m != 0 {
			b := uint(bits.TrailingZeros64(m))
			if int(b) < 36 {
				allCount[b]++
				if isInc {
					incCount[b]++
				}
			}
			m &= m - 1
		}
	}
	if totalInc < 3 || totalAll == 0 {
		return nil
	}
	var out []BlindspotLift
	for b := 0; b < 36; b++ {
		if incCount[b] < 3 || allCount[b] == 0 {
			continue
		}
		pInc := float64(incCount[b]) / float64(totalInc)
		pAll := float64(allCount[b]) / float64(totalAll)
		lift := pInc / pAll
		if lift >= 2.0 {
			out = append(out, BlindspotLift{
				Primitive: ShapePrimitives[b],
				Lift:      lift,
				IncidentN: incCount[b],
				CorpusN:   allCount[b],
			})
		}
	}
	slices.SortFunc(out, func(a, b BlindspotLift) int {
		if a.Lift != b.Lift {
			if a.Lift > b.Lift {
				return -1
			}
			return 1
		}
		if a.IncidentN != b.IncidentN {
			return b.IncidentN - a.IncidentN
		}
		return strings.Compare(a.Primitive, b.Primitive)
	})
	if len(out) > maxOut {
		out = out[:maxOut]
	}
	return out
}
