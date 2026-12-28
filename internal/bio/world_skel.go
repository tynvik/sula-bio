package bio

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

// SBWS01 binary skeleton format constants (§2.5.2).
const (
	sbws01Magic          = "SBWS01\x00\x01"
	sbws01HeaderLen      = 256
	sbws01ConfigRefLen   = 40
	sbws01RowLen         = 160
	sbws01MACLen         = 32
	sbws01MaxConfigRefs  = 16
	sbws01MaxFileBytes   = 64 << 20 // 64 MiB hard cap
	sbws01ProjRev        = 2        // Bumped to 2 so pre-fix v1 skeletons rebuild cleanly with tenant-first refs & exact TotalFolded/warnings
	sbws01MaxAge         = 24 * time.Hour
	sbws01MaxHotCands    = 2000
	sbws01KeyFileName    = "world_skel.key"
	sbws01DirName        = "world_skel"
	sbws01MasterKeyBytes = 32
	sbws01KeyFileBytes   = 36 // 32B key + 4B CRC32C
	sbws01NoIdx          = ^uint32(0)

	// Header flags (bits 0..1 only; bits 2..31 must be zero)
	sbwsFlagHasControllers uint32 = 1 << 0
	sbwsFlagRestricted     uint32 = 1 << 1
	sbwsFlagValidMask      uint32 = sbwsFlagHasControllers | sbwsFlagRestricted

	// Row flags (bits 0..10 only; bits 11..31 must be zero).
	// Rows with RowFlags == 0 are verified winning-amend HMAC rows (ignored by active/superseded scans).
	sbwsRowActive            uint32 = 1 << 0
	sbwsRowSuperseded        uint32 = 1 << 1
	sbwsRowContested         uint32 = 1 << 2
	sbwsRowState             uint32 = 1 << 3
	sbwsRowGrain             uint32 = 1 << 4
	sbwsRowHasReviewAt       uint32 = 1 << 5
	sbwsRowReviewDateOnly    uint32 = 1 << 6
	sbwsRowReviewed          uint32 = 1 << 7
	sbwsRowShadowFolded      uint32 = 1 << 8
	sbwsRowStrictDismissed   uint32 = 1 << 9
	sbwsRowCounterpartHidden uint32 = 1 << 10
	sbwsRowValidMask         uint32 = (1 << 11) - 1

	// ConfigRef fields
	sbwsCfgName      uint32 = 1
	sbwsCfgLifecycle uint32 = 2
	sbwsCfgTenant    uint32 = 3
	sbwsCfgAnchors   uint32 = 4
	sbwsCfgTopic     uint32 = 5

	// Warning / feature bits
	sbwsWarnInvisibleUnicode uint32 = 1 << 0
	sbwsWarnDanglingRef      uint32 = 1 << 1
	sbwsWarnHasSessionLinks  uint32 = 1 << 2
)

// SkeletonHotHits counts verified SBWS01 hot-path projections served without
// cold LoadLedger (used by R11 and parity tests to prove hot-path execution).
var SkeletonHotHits atomic.Int64

var (
	crc32Castagnoli = crc32.MakeTable(crc32.Castagnoli)

	skelBypassMu sync.RWMutex
	skelBypassed = map[string]bool{}
)

// SkeletonStore carries immutable caller-side storage paths and write policy
// into SkeletonHydrator, PersistWorldSkeleton, and DeleteWorldSkeleton so
// workers NEVER share a mutable/closable *store.Home across goroutine lifetimes (P1-8).
type SkeletonStore struct {
	CachePath   string
	PrivatePath string
	AllowWrite  bool
}

// SkeletonStoreFromHome snapshots immutable caller-side skeleton paths and write
// permission from callerHome.
func SkeletonStoreFromHome(callerHome *store.Home, allowCacheWrite bool) SkeletonStore {
	if callerHome == nil {
		return SkeletonStore{}
	}
	return SkeletonStore{
		CachePath:   callerHome.CachePath(),
		PrivatePath: callerHome.PrivatePath(),
		AllowWrite:  allowCacheWrite && callerHome.PotentiallyWritable(),
	}
}

func (st SkeletonStore) configured() bool {
	return st.CachePath != "" && st.PrivatePath != ""
}

// SkeletonState describes the verification state machine outcome for SBWS01 (§2.5.4).
type SkeletonState string

const (
	SkelAbsent      SkeletonState = "ABSENT"
	SkelValid       SkeletonState = "VALID"
	SkelStale       SkeletonState = "STALE"
	SkelCorrupt     SkeletonState = "CORRUPT"
	SkelQuarantined SkeletonState = "QUARANTINED"
)

// SkeletonTestHooks allows deterministic white-box testing of R8 concurrent write races.
type SkeletonTestHooks struct {
	AfterScan func()
}

type sbwsKeys struct {
	master   [32]byte
	keyID    [8]byte
	kFile    [32]byte
	kSlot    [32]byte
	kPrefix1 [32]byte
	kTopic   [32]byte
	kScope   [32]byte
	kContent [32]byte
	kMAC     [32]byte
}

func deriveSBWSKeys(master [32]byte) sbwsKeys {
	sub := func(label string) [32]byte {
		m := hmac.New(sha256.New, master[:])
		_, _ = m.Write([]byte("sula-bio/SBWS01/" + label + "/v1"))
		var out [32]byte
		copy(out[:], m.Sum(nil))
		return out
	}
	var kid [8]byte
	{
		m := hmac.New(sha256.New, master[:])
		_, _ = m.Write([]byte("key-id"))
		copy(kid[:], m.Sum(nil)[:8])
	}
	return sbwsKeys{
		master:   master,
		keyID:    kid,
		kFile:    sub("file"),
		kSlot:    sub("slot"),
		kPrefix1: sub("prefix1"),
		kTopic:   sub("topic"),
		kScope:   sub("scope"),
		kContent: sub("content"),
		kMAC:     sub("mac"),
	}
}

func hmac32(key [32]byte, data []byte) [32]byte {
	m := hmac.New(sha256.New, key[:])
	_, _ = m.Write(data)
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func hmac16(key [32]byte, data []byte) [16]byte {
	full := hmac32(key, data)
	var out [16]byte
	copy(out[:], full[:16])
	return out
}

func (k sbwsKeys) eid2(entityID string) string {
	h := hmac32(k.kFile, []byte(entityID))
	return hex.EncodeToString(h[:])[:32]
}

func (k sbwsKeys) eidHMAC(entityID string) [32]byte {
	return hmac32(k.kFile, []byte("eid:"+entityID))
}

func (k sbwsKeys) scopeHMAC(scope *PeerScope) [32]byte {
	if scope == nil {
		return hmac32(k.kScope, []byte("nil"))
	}
	norm := PeerScope{
		ScopeMode:            scope.ScopeMode,
		AllowTopics:          slices.Clone(scope.AllowTopics),
		AllowSubjectPrefixes: slices.Clone(scope.AllowSubjectPrefixes),
		AllowSessions:        scope.AllowSessions,
		Restricted:           scope.Restricted,
		EmptyIntersection:    scope.EmptyIntersection,
	}
	slices.Sort(norm.AllowTopics)
	slices.Sort(norm.AllowSubjectPrefixes)
	raw, _ := json.Marshal(norm)
	return hmac32(k.kScope, raw)
}

func (k sbwsKeys) slotHMAC(entityID, canonKey string) [16]byte {
	if canonKey == "" {
		return [16]byte{}
	}
	buf := make([]byte, 0, len(entityID)+1+len(canonKey))
	buf = append(buf, entityID...)
	buf = append(buf, 0)
	buf = append(buf, canonKey...)
	return hmac16(k.kSlot, buf)
}

func firstKeySegment(k string) string {
	k = strings.TrimSpace(k)
	if k == "" {
		return ""
	}
	for i := 0; i < len(k); i++ {
		if k[i] == '.' || k[i] == '/' || k[i] == '_' || k[i] == ':' || k[i] == '-' {
			return k[:i+1]
		}
	}
	return k
}

// hasFullFirstSegment reports whether prefix includes a complete first segment
// (with trailing separator or exact segment delimiter) so prefix1_hmac can safely
// narrow candidates without false negatives.
func hasFullFirstSegment(prefix string) (string, bool) {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return "", false
	}
	for i := 0; i < len(p); i++ {
		if p[i] == '.' || p[i] == '/' || p[i] == '_' || p[i] == ':' || p[i] == '-' {
			return p[:i+1], true
		}
	}
	return "", false
}

func (k sbwsKeys) prefix1HMAC(key string) [16]byte {
	seg := firstKeySegment(key)
	if seg == "" {
		return [16]byte{}
	}
	return hmac16(k.kPrefix1, []byte(seg))
}

func (k sbwsKeys) topicHMAC(topic string) [16]byte {
	if topic == "" {
		return [16]byte{}
	}
	return hmac16(k.kTopic, []byte(topic))
}

func (k sbwsKeys) entryScopeHMAC(scope string) [16]byte {
	if scope == "" {
		return [16]byte{}
	}
	return hmac16(k.kScope, []byte("entry:"+scope))
}

func (k sbwsKeys) contentHMAC(rawFile []byte) [32]byte {
	sum := sha256.Sum256(rawFile)
	return hmac32(k.kContent, sum[:])
}

func skeletonDisabledByEnv() bool {
	return strings.TrimSpace(os.Getenv("MEMLEDGER_NO_SKELETON")) == "1"
}

func openPinnedDirEnsure(dir string, allowCreate bool) (*os.Root, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, errors.New("absolute directory required")
	}
	if root, err := store.OpenDirPinned(dir); err == nil {
		return root, nil
	} else if !allowCreate {
		return nil, err
	}
	// Ensure parent exists before pinned open; reject if target itself is a symlink.
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return nil, errors.New("unsafe skeleton directory")
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	return store.OpenDirPinned(dir)
}

func openPinnedSkelDir(cachePath string, allowCreate bool) (*os.Root, error) {
	cacheRoot, err := openPinnedDirEnsure(cachePath, allowCreate)
	if err != nil {
		return nil, err
	}
	defer cacheRoot.Close()
	if skelRoot, err := cacheRoot.OpenRoot(sbws01DirName); err == nil {
		// Verify world_skel itself is not a symlink.
		if st, lErr := cacheRoot.Lstat(sbws01DirName); lErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			skelRoot.Close()
			return nil, errors.New("unsafe world_skel directory")
		}
		return skelRoot, nil
	}
	if !allowCreate {
		return nil, os.ErrNotExist
	}
	if err := cacheRoot.Mkdir(sbws01DirName, 0o700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	if st, lErr := cacheRoot.Lstat(sbws01DirName); lErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return nil, errors.New("unsafe world_skel directory")
	}
	return cacheRoot.OpenRoot(sbws01DirName)
}

func loadOrCreateSBWSKeys(st SkeletonStore, allowCreate bool) (sbwsKeys, bool, error) {
	if !st.configured() {
		return sbwsKeys{}, false, nil
	}
	canWrite := allowCreate && st.AllowWrite
	privRoot, err := openPinnedDirEnsure(st.PrivatePath, canWrite)
	if err != nil {
		if os.IsNotExist(err) {
			return sbwsKeys{}, false, nil
		}
		return sbwsKeys{}, false, nil
	}
	defer privRoot.Close()

	readKey := func() (sbwsKeys, bool, bool, error) {
		raw, err := store.ReadRegularBounded(privRoot, sbws01KeyFileName, sbws01KeyFileBytes)
		if err != nil {
			if os.IsNotExist(err) {
				return sbwsKeys{}, false, false, nil
			}
			// Size-exceeded or corrupt regular file can be self-healed when allowed.
			if strings.Contains(err.Error(), "E_BUDGET") {
				return sbwsKeys{}, false, true, err
			}
			return sbwsKeys{}, false, false, err
		}
		if len(raw) != sbws01KeyFileBytes {
			return sbwsKeys{}, false, true, errors.New("corrupt world_skel.key length")
		}
		wantCRC := binary.LittleEndian.Uint32(raw[32:36])
		if crc32.Checksum(raw[:32], crc32Castagnoli) != wantCRC {
			return sbwsKeys{}, false, true, errors.New("corrupt world_skel.key CRC32C")
		}
		var master [32]byte
		copy(master[:], raw[:32])
		return deriveSBWSKeys(master), true, false, nil
	}

	k, ok, corrupt, rErr := readKey()
	if ok {
		return k, true, nil
	}
	if rErr != nil && !corrupt {
		return sbwsKeys{}, false, rErr
	}
	if !canWrite {
		return sbwsKeys{}, false, rErr
	}
	// Atomic create / self-heal via temp file + Sync + Close + pinned Rename so concurrent
	// readers never observe a missing or half-written world_skel.key (P2).
	var buf [sbws01KeyFileBytes]byte
	if _, err := rand.Read(buf[:32]); err != nil {
		return sbwsKeys{}, false, err
	}
	binary.LittleEndian.PutUint32(buf[32:36], crc32.Checksum(buf[:32], crc32Castagnoli))
	var randSuffix [8]byte
	_, _ = rand.Read(randSuffix[:])
	tmpName := ".tmp-skelkey-" + hex.EncodeToString(randSuffix[:])
	f, err := privRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return sbwsKeys{}, false, nil
	}
	_, wErr := f.Write(buf[:])
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = privRoot.Remove(tmpName)
		return sbwsKeys{}, false, nil
	}
	// If another process raced to create a valid key while we were not self-healing, prefer theirs.
	if !corrupt {
		if k2, ok2, _, _ := readKey(); ok2 {
			_ = privRoot.Remove(tmpName)
			return k2, true, nil
		}
	}
	if err := privRoot.Rename(tmpName, sbws01KeyFileName); err != nil {
		_ = privRoot.Remove(tmpName)
		if k2, ok2, _, err2 := readKey(); ok2 {
			return k2, true, err2
		}
		return sbwsKeys{}, false, nil
	}
	var master [32]byte
	copy(master[:], buf[:32])
	return deriveSBWSKeys(master), true, nil
}

func skeletonFileName(keys sbwsKeys, entityID string) string {
	return keys.eid2(entityID) + ".bin"
}

func skeletonBypassKey(cachePath, baseName string) string {
	return filepath.Join(cachePath, sbws01DirName, baseName)
}

// DeleteWorldSkeleton removes any reader-side SBWS01 skeleton AND any
// quarantined .bad-* copies for entityID inside pinned world_skel/ (P1-6).
// Called immediately whenever a peer is Denied, Revoked, or Hidden (§2.5.1).
func DeleteWorldSkeleton(st SkeletonStore, entityID string) {
	if !st.configured() || entityID == "" {
		return
	}
	keys, ok, err := loadOrCreateSBWSKeys(st, false)
	if err != nil || !ok {
		return
	}
	skelRoot, err := openPinnedSkelDir(st.CachePath, false)
	if err != nil {
		return
	}
	defer skelRoot.Close()
	base := skeletonFileName(keys, entityID)
	_ = skelRoot.Remove(base)
	// Also purge any quarantined <eid2>.bin.bad-* copies so zero metadata lingers (P1-6).
	badPrefix := base + ".bad-"
	if dirF, err := skelRoot.Open("."); err == nil {
		names, _ := dirF.Readdirnames(-1)
		_ = dirF.Close()
		for _, name := range names {
			if strings.HasPrefix(name, badPrefix) {
				_ = skelRoot.Remove(name)
			}
		}
	}
	skelBypassMu.Lock()
	delete(skelBypassed, skeletonBypassKey(st.CachePath, base))
	skelBypassMu.Unlock()
}

type sbwsHeader struct {
	FoldRev         uint32
	ProjRev         uint32
	Flags           uint32
	BuiltAtUnixNano int64
	KeyID           [8]byte
	EIDHMAC         [32]byte
	StateRoot       StateRoot
	ScopeHMAC       [32]byte
	LedgerHead      string
	ListingCount    uint32
	WarnBits        uint32
	TotalFolded     uint32 // proj_rev>=2: exact unscoped/unfiltered FoldedCount (incl. superseded amends/observations/erased)
}

type sbwsConfigRef struct {
	FileIdx     uint32
	Field       uint32
	ContentHMAC [32]byte
}

type sbwsRow struct {
	FileIdx          uint32
	RowFlags         uint32
	ReviewAtUnix     int64
	ConflictGroup    uint32
	ShadowHeadRow    uint32
	AmendFileIdx     uint32
	SlotHMAC         [16]byte
	Prefix1HMAC      [16]byte
	GivenPrefix1HMAC [16]byte
	TopicHMAC        [16]byte
	ScopeHMAC        [16]byte
	ContentHMAC      [32]byte
	AtUnixMs         int64
}

// SkeletonView holds a fully verified, decoded SBWS01 skeleton ready for O(k) hot-path preads.
type SkeletonView struct {
	Header     sbwsHeader
	ConfigRefs []sbwsConfigRef
	Rows       []sbwsRow
	keys       sbwsKeys
	cachePath  string
	baseName   string
	allowWrite bool
}

func encodeSkeleton(hdr sbwsHeader, cfgRefs []sbwsConfigRef, rows []sbwsRow, keys sbwsKeys) ([]byte, error) {
	if len(cfgRefs) > sbws01MaxConfigRefs {
		return nil, fail(ErrBudget, "too many SBWS01 ConfigRefs")
	}
	if len(hdr.LedgerHead) > 64 {
		return nil, fail(ErrBudget, "ledger_head exceeds 64 bytes")
	}
	totalLen := sbws01HeaderLen + len(cfgRefs)*sbws01ConfigRefLen + len(rows)*sbws01RowLen + sbws01MACLen
	if totalLen > sbws01MaxFileBytes {
		return nil, fail(ErrBudget, "SBWS01 skeleton exceeds 64 MiB limit")
	}
	buf := make([]byte, totalLen)

	pos := sbws01HeaderLen
	for _, cr := range cfgRefs {
		binary.LittleEndian.PutUint32(buf[pos:pos+4], cr.FileIdx)
		binary.LittleEndian.PutUint32(buf[pos+4:pos+8], cr.Field)
		copy(buf[pos+8:pos+40], cr.ContentHMAC[:])
		pos += sbws01ConfigRefLen
	}
	for _, r := range rows {
		binary.LittleEndian.PutUint32(buf[pos:pos+4], r.FileIdx)
		binary.LittleEndian.PutUint32(buf[pos+4:pos+8], r.RowFlags&sbwsRowValidMask)
		binary.LittleEndian.PutUint64(buf[pos+8:pos+16], uint64(r.ReviewAtUnix))
		binary.LittleEndian.PutUint32(buf[pos+16:pos+20], r.ConflictGroup)
		binary.LittleEndian.PutUint32(buf[pos+20:pos+24], r.ShadowHeadRow)
		binary.LittleEndian.PutUint32(buf[pos+24:pos+28], r.AmendFileIdx)
		// 28..32 reserved 0
		copy(buf[pos+32:pos+48], r.SlotHMAC[:])
		copy(buf[pos+48:pos+64], r.Prefix1HMAC[:])
		copy(buf[pos+64:pos+80], r.GivenPrefix1HMAC[:])
		copy(buf[pos+80:pos+96], r.TopicHMAC[:])
		copy(buf[pos+96:pos+112], r.ScopeHMAC[:])
		copy(buf[pos+112:pos+144], r.ContentHMAC[:])
		binary.LittleEndian.PutUint64(buf[pos+144:pos+152], uint64(r.AtUnixMs))
		// 152..156 reserved 0
		rowCRC := crc32.Checksum(buf[pos:pos+156], crc32Castagnoli)
		binary.LittleEndian.PutUint32(buf[pos+156:pos+160], rowCRC)
		pos += sbws01RowLen
	}
	bodyCRC := crc32.Checksum(buf[sbws01HeaderLen:pos], crc32Castagnoli)

	copy(buf[0:8], sbws01Magic)
	binary.LittleEndian.PutUint16(buf[8:10], sbws01HeaderLen)
	binary.LittleEndian.PutUint16(buf[10:12], sbws01RowLen)
	binary.LittleEndian.PutUint16(buf[12:14], sbws01ConfigRefLen)
	binary.LittleEndian.PutUint16(buf[14:16], uint16(len(cfgRefs)))
	binary.LittleEndian.PutUint32(buf[16:20], uint32(len(rows)))
	binary.LittleEndian.PutUint32(buf[20:24], hdr.FoldRev)
	binary.LittleEndian.PutUint32(buf[24:28], hdr.ProjRev)
	binary.LittleEndian.PutUint32(buf[28:32], hdr.Flags&sbwsFlagValidMask)
	binary.LittleEndian.PutUint64(buf[32:40], uint64(hdr.BuiltAtUnixNano))
	copy(buf[40:48], keys.keyID[:])
	copy(buf[48:80], hdr.EIDHMAC[:])
	copy(buf[80:112], hdr.StateRoot[:])
	copy(buf[112:144], hdr.ScopeHMAC[:])
	copy(buf[144:144+len(hdr.LedgerHead)], hdr.LedgerHead)
	binary.LittleEndian.PutUint32(buf[208:212], hdr.ListingCount)
	binary.LittleEndian.PutUint32(buf[212:216], hdr.WarnBits)
	if hdr.ProjRev >= 2 {
		binary.LittleEndian.PutUint32(buf[216:220], hdr.TotalFolded)
		// 220..248 reserved 0
	}
	binary.LittleEndian.PutUint32(buf[248:252], bodyCRC)
	hdrCRC := crc32.Checksum(buf[0:252], crc32Castagnoli)
	binary.LittleEndian.PutUint32(buf[252:256], hdrCRC)

	mac := hmac32(keys.kMAC, buf[:pos])
	copy(buf[pos:pos+sbws01MACLen], mac[:])
	return buf, nil
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func decodeSkeletonRaw(data []byte, keys *sbwsKeys) (*SkeletonView, error) {
	if len(data) < sbws01HeaderLen+sbws01MACLen || len(data) > sbws01MaxFileBytes {
		return nil, errors.New("sbws01: invalid length")
	}
	if string(data[0:8]) != sbws01Magic {
		return nil, errors.New("sbws01: bad magic")
	}
	hLen := binary.LittleEndian.Uint16(data[8:10])
	rLen := binary.LittleEndian.Uint16(data[10:12])
	cLen := binary.LittleEndian.Uint16(data[12:14])
	cCnt := binary.LittleEndian.Uint16(data[14:16])
	rCnt := binary.LittleEndian.Uint32(data[16:20])
	if hLen != sbws01HeaderLen || rLen != sbws01RowLen || cLen != sbws01ConfigRefLen || cCnt > sbws01MaxConfigRefs {
		return nil, errors.New("sbws01: invalid header geometry")
	}
	expectedSize := int64(sbws01HeaderLen) + int64(cCnt)*int64(sbws01ConfigRefLen) + int64(rCnt)*int64(sbws01RowLen) + int64(sbws01MACLen)
	if int64(len(data)) != expectedSize {
		return nil, errors.New("sbws01: size mismatch")
	}
	projRev := binary.LittleEndian.Uint32(data[24:28])
	if projRev >= 2 {
		if !isAllZero(data[220:248]) {
			return nil, errors.New("sbws01: non-zero reserved header bytes")
		}
	} else {
		if !isAllZero(data[216:248]) {
			return nil, errors.New("sbws01: non-zero reserved header bytes")
		}
	}
	flags := binary.LittleEndian.Uint32(data[28:32])
	if flags&^sbwsFlagValidMask != 0 {
		return nil, errors.New("sbws01: non-zero reserved header flags")
	}
	wantHdrCRC := binary.LittleEndian.Uint32(data[252:256])
	if crc32.Checksum(data[0:252], crc32Castagnoli) != wantHdrCRC {
		return nil, errors.New("sbws01: header CRC32C mismatch")
	}
	bodyEnd := len(data) - sbws01MACLen
	wantBodyCRC := binary.LittleEndian.Uint32(data[248:252])
	if crc32.Checksum(data[sbws01HeaderLen:bodyEnd], crc32Castagnoli) != wantBodyCRC {
		return nil, errors.New("sbws01: body CRC32C mismatch")
	}
	if keys != nil {
		wantMAC := hmac32(keys.kMAC, data[:bodyEnd])
		if !hmac.Equal(wantMAC[:], data[bodyEnd:]) {
			return nil, errors.New("sbws01: MAC mismatch")
		}
	}

	var hdr sbwsHeader
	hdr.FoldRev = binary.LittleEndian.Uint32(data[20:24])
	hdr.ProjRev = binary.LittleEndian.Uint32(data[24:28])
	hdr.Flags = flags
	hdr.BuiltAtUnixNano = int64(binary.LittleEndian.Uint64(data[32:40]))
	copy(hdr.KeyID[:], data[40:48])
	copy(hdr.EIDHMAC[:], data[48:80])
	copy(hdr.StateRoot[:], data[80:112])
	copy(hdr.ScopeHMAC[:], data[112:144])
	lhRaw := data[144:208]
	nul := bytes.IndexByte(lhRaw, 0)
	if nul >= 0 {
		if !isAllZero(lhRaw[nul:]) {
			return nil, errors.New("sbws01: non-zero padding after ledger_head")
		}
		hdr.LedgerHead = string(lhRaw[:nul])
	} else {
		hdr.LedgerHead = string(lhRaw)
	}
	hdr.ListingCount = binary.LittleEndian.Uint32(data[208:212])
	hdr.WarnBits = binary.LittleEndian.Uint32(data[212:216])
	if hdr.ProjRev >= 2 {
		hdr.TotalFolded = binary.LittleEndian.Uint32(data[216:220])
	}

	pos := sbws01HeaderLen
	cfgRefs := make([]sbwsConfigRef, int(cCnt))
	for i := range cfgRefs {
		cr := sbwsConfigRef{
			FileIdx: binary.LittleEndian.Uint32(data[pos : pos+4]),
			Field:   binary.LittleEndian.Uint32(data[pos+4 : pos+8]),
		}
		if cr.FileIdx >= hdr.ListingCount || cr.Field < sbwsCfgName || cr.Field > sbwsCfgTopic {
			return nil, errors.New("sbws01: invalid ConfigRef index or field")
		}
		copy(cr.ContentHMAC[:], data[pos+8:pos+40])
		cfgRefs[i] = cr
		pos += sbws01ConfigRefLen
	}

	rows := make([]sbwsRow, int(rCnt))
	for i := range rows {
		if !isAllZero(data[pos+28:pos+32]) || !isAllZero(data[pos+152:pos+156]) {
			return nil, errors.New("sbws01: non-zero reserved row bytes")
		}
		wantRowCRC := binary.LittleEndian.Uint32(data[pos+156 : pos+160])
		if crc32.Checksum(data[pos:pos+156], crc32Castagnoli) != wantRowCRC {
			return nil, errors.New("sbws01: row CRC32C mismatch")
		}
		rFlags := binary.LittleEndian.Uint32(data[pos+4 : pos+8])
		if rFlags&^sbwsRowValidMask != 0 {
			return nil, errors.New("sbws01: non-zero reserved row flags")
		}
		fIdx := binary.LittleEndian.Uint32(data[pos : pos+4])
		if fIdx >= hdr.ListingCount {
			return nil, errors.New("sbws01: row file_idx out of bounds")
		}
		shRow := binary.LittleEndian.Uint32(data[pos+20 : pos+24])
		if shRow != sbws01NoIdx && shRow >= rCnt {
			return nil, errors.New("sbws01: shadow_head_row out of bounds")
		}
		amIdx := binary.LittleEndian.Uint32(data[pos+24 : pos+28])
		if amIdx != sbws01NoIdx && amIdx >= hdr.ListingCount {
			return nil, errors.New("sbws01: amend_file_idx out of bounds")
		}
		var r sbwsRow
		r.FileIdx = fIdx
		r.RowFlags = rFlags
		r.ReviewAtUnix = int64(binary.LittleEndian.Uint64(data[pos+8 : pos+16]))
		r.ConflictGroup = binary.LittleEndian.Uint32(data[pos+16 : pos+20])
		r.ShadowHeadRow = shRow
		r.AmendFileIdx = amIdx
		copy(r.SlotHMAC[:], data[pos+32:pos+48])
		copy(r.Prefix1HMAC[:], data[pos+48:pos+64])
		copy(r.GivenPrefix1HMAC[:], data[pos+64:pos+80])
		copy(r.TopicHMAC[:], data[pos+80:pos+96])
		copy(r.ScopeHMAC[:], data[pos+96:pos+112])
		copy(r.ContentHMAC[:], data[pos+112:pos+144])
		r.AtUnixMs = int64(binary.LittleEndian.Uint64(data[pos+144 : pos+152]))
		rows[i] = r
		pos += sbws01RowLen
	}

	sv := &SkeletonView{
		Header:     hdr,
		ConfigRefs: cfgRefs,
		Rows:       rows,
	}
	if keys != nil {
		sv.keys = *keys
	}
	return sv, nil
}

// DecodeSkeletonForFuzz exposes the strict SBWS01 structural decoder for fuzzing.
func DecodeSkeletonForFuzz(data []byte) error {
	_, err := decodeSkeletonRaw(data, nil)
	return err
}

func quarantineSkeletonInPinnedDir(cachePath, baseName string, allowWrite bool) {
	if cachePath == "" || baseName == "" {
		return
	}
	bKey := skeletonBypassKey(cachePath, baseName)
	if !allowWrite {
		// Read-only store: never touch disk; bypass in-process only.
		skelBypassMu.Lock()
		skelBypassed[bKey] = true
		skelBypassMu.Unlock()
		return
	}
	skelRoot, err := openPinnedSkelDir(cachePath, false)
	if err != nil {
		skelBypassMu.Lock()
		skelBypassed[bKey] = true
		skelBypassMu.Unlock()
		return
	}
	defer skelRoot.Close()

	// Keep at most 2 quarantined copies per eid2.
	badPrefix := baseName + ".bad-"
	if dirF, err := skelRoot.Open("."); err == nil {
		names, _ := dirF.Readdirnames(-1)
		_ = dirF.Close()
		var bads []string
		for _, n := range names {
			if strings.HasPrefix(n, badPrefix) {
				bads = append(bads, n)
			}
		}
		if len(bads) >= 2 {
			slices.Sort(bads)
			for _, old := range bads[:len(bads)-1] {
				_ = skelRoot.Remove(old)
			}
		}
	}
	dst := fmt.Sprintf("%s.bad-%d", baseName, time.Now().UnixNano())
	if err := skelRoot.Rename(baseName, dst); err != nil {
		if rErr := skelRoot.Remove(baseName); rErr != nil {
			skelBypassMu.Lock()
			skelBypassed[bKey] = true
			skelBypassMu.Unlock()
		}
	}
}

func loadAndVerifySkeleton(
	st SkeletonStore,
	entityID string,
	stateRoot StateRoot,
	listing *LedgerListing,
	now time.Time,
) (*SkeletonView, SkeletonState) {
	if skeletonDisabledByEnv() || !st.configured() || entityID == "" || listing == nil {
		return nil, SkelAbsent
	}
	keys, ok, err := loadOrCreateSBWSKeys(st, false)
	if err != nil || !ok {
		return nil, SkelAbsent
	}
	base := skeletonFileName(keys, entityID)
	bKey := skeletonBypassKey(st.CachePath, base)
	skelBypassMu.RLock()
	bypassed := skelBypassed[bKey]
	skelBypassMu.RUnlock()
	if bypassed {
		return nil, SkelQuarantined
	}
	skelRoot, err := openPinnedSkelDir(st.CachePath, false)
	if err != nil {
		return nil, SkelAbsent
	}
	defer skelRoot.Close()

	// P1-8: Size-bounded pinned read (caps at 64 MiB BEFORE reading; rejects symlinks).
	raw, err := store.ReadRegularBounded(skelRoot, base, sbws01MaxFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, SkelAbsent
		}
		if strings.Contains(err.Error(), "E_BUDGET") {
			quarantineSkeletonInPinnedDir(st.CachePath, base, st.AllowWrite)
			return nil, SkelQuarantined
		}
		return nil, SkelAbsent
	}
	sv, err := decodeSkeletonRaw(raw, &keys)
	if err != nil {
		quarantineSkeletonInPinnedDir(st.CachePath, base, st.AllowWrite)
		return nil, SkelQuarantined
	}
	sv.cachePath = st.CachePath
	sv.baseName = base
	sv.allowWrite = st.AllowWrite
	wantEID := keys.eidHMAC(entityID)
	if !hmac.Equal(sv.Header.EIDHMAC[:], wantEID[:]) {
		quarantineSkeletonInPinnedDir(st.CachePath, base, st.AllowWrite)
		return nil, SkelQuarantined
	}
	if sv.Header.KeyID != keys.keyID ||
		sv.Header.FoldRev != FoldRev ||
		sv.Header.ProjRev != sbws01ProjRev ||
		sv.Header.StateRoot != stateRoot ||
		int(sv.Header.ListingCount) != len(listing.Files) {
		return nil, SkelStale
	}
	if now.IsZero() {
		now = time.Now()
	}
	builtAt := time.Unix(0, sv.Header.BuiltAtUnixNano)
	if now.Sub(builtAt) >= sbws01MaxAge || builtAt.After(now.Add(5*time.Minute)) {
		return nil, SkelStale
	}
	return sv, SkelValid
}

// CheckScope verifies that a loaded SkeletonView matches the live PeerScope.
func (sv *SkeletonView) CheckScope(scope *PeerScope) bool {
	if sv == nil {
		return false
	}
	want := sv.keys.scopeHMAC(scope)
	return hmac.Equal(sv.Header.ScopeHMAC[:], want[:])
}

// HotWarnings reconstructs entity-level Warnings from a verified SkeletonView
// and live LawLedger matching WorldBase.Warnings() identically (P1-1).
func (sv *SkeletonView) HotWarnings(laws LawLedger, scope *PeerScope) []string {
	var out []string
	if sv != nil {
		if scope == nil && sv.Header.WarnBits&sbwsWarnDanglingRef != 0 {
			out = append(out, WarnDanglingRef)
		}
		if sv.Header.WarnBits&sbwsWarnInvisibleUnicode != 0 {
			out = append(out, WarnInvisibleUnicode)
		}
	}
	if scope == nil {
		out = append(out, laws.Warnings...)
	}
	return unique(out)
}

// SkeletonHydrator implements ConfigHydrator using reader-side SBWS01 skeletons
// so BindVerifiedHydrated can verify real Tenant/DisplayName/Lifecycle/Anchors
// via O(1) ConfigRef preads without full ledger scans when state_root matches.
type SkeletonHydrator struct {
	Store SkeletonStore
	Now   time.Time
}

func (sh SkeletonHydrator) Hydrate(ctx context.Context, h *store.Home, cfg *ConfigV3) (*Hydration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if skeletonDisabledByEnv() || !sh.Store.configured() {
		return LedgerHydrator{}.Hydrate(ctx, h, cfg)
	}
	root, listing, cacheable, err := ComputeStateRoot(ctx, h, *cfg)
	if err != nil {
		// Propagate context cancellation/deadline; fall back cold on non-fatal state_root errors (P2).
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return LedgerHydrator{}.Hydrate(ctx, h, cfg)
	}
	if cacheable {
		sv, st := loadAndVerifySkeleton(sh.Store, cfg.EntityID, root, listing, sh.Now)
		if st == SkelValid && sv != nil {
			if err := hydrateConfigFromSkeletonRefs(ctx, h, cfg, sv, listing); err == nil {
				return &Hydration{
					Skeleton:         sv,
					Listing:          listing,
					Root:             root,
					Cacheable:        true,
					SkeletonWasValid: true,
				}, nil
			}
			quarantineSkeletonInPinnedDir(sv.cachePath, sv.baseName, sv.allowWrite)
		}
	}
	// Cold fallback: load full ledger once and retain StateRoot/Listing for S1==S2 persist.
	led, err := HydrateConfigLoaded(ctx, h, cfg)
	if err != nil {
		return nil, err
	}
	return &Hydration{
		Ledger:    led,
		Listing:   listing,
		Root:      root,
		Cacheable: cacheable,
	}, nil
}

func verifyAndReadSkeletonEntry(h *store.Home, cfg ConfigV3, rel string, wantHMAC [32]byte, keys sbwsKeys, vOpts VerifyEntryV4Options) (EntryV4, error) {
	raw, err := store.ReadRegularBounded(h.Root(), path.Join("entries", rel), maxEntryBytes)
	if err != nil {
		return EntryV4{}, err
	}
	gotHMAC := keys.contentHMAC(raw)
	if !hmac.Equal(gotHMAC[:], wantHMAC[:]) {
		return EntryV4{}, errors.New("sbws01: pread content_hmac mismatch")
	}
	e, err := ParseEntryV4(raw, vOpts)
	if err != nil {
		return EntryV4{}, err
	}
	// Verify L1 address matches path!
	parts := strings.SplitN(rel, "/", 2)
	if len(parts) != 2 || e.HK[:2] != parts[0] || !strings.HasPrefix(parts[1], "k-"+e.HK+".") {
		return EntryV4{}, errors.New("sbws01: L1 path/address mismatch")
	}
	e.RelPath = path.Join("entries", rel)
	return e, nil
}

func buildVerifyOptsForTarget(h *store.Home, cfg ConfigV3) (VerifyEntryV4Options, error) {
	_, tombstones, err := entryGovDigest(h, cfg)
	if err != nil {
		return VerifyEntryV4Options{}, err
	}
	root := h.Root()
	pubkeys := mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(root))
	revoked := cfg.ControllerRevoked()
	endorsements := cfg.ControllerEndorsements()
	return VerifyEntryV4Options{
		ExpectedEID:  cfg.EntityID,
		Tombstones:   tombstones,
		Controllers:  cfg.ActiveControllers(),
		PubKeys:      pubkeys,
		Revoked:      revoked,
		Endorsements: endorsements,
	}, nil
}

func hydrateConfigFromSkeletonRefs(ctx context.Context, h *store.Home, cfg *ConfigV3, sv *SkeletonView, listing *LedgerListing) error {
	if len(sv.ConfigRefs) == 0 {
		return nil
	}
	vOpts, err := buildVerifyOptsForTarget(h, *cfg)
	if err != nil {
		return err
	}
	seen := map[uint32]EntryV4{}
	var entries []EntryV4
	for _, cr := range sv.ConfigRefs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if int(cr.FileIdx) >= len(listing.Files) {
			return errors.New("sbws01: config ref file_idx out of bounds")
		}
		if _, ok := seen[cr.FileIdx]; ok {
			continue
		}
		e, err := verifyAndReadSkeletonEntry(h, *cfg, listing.Files[cr.FileIdx], cr.ContentHMAC, sv.keys, vOpts)
		if err != nil {
			return err
		}
		seen[cr.FileIdx] = e
		entries = append(entries, e)
	}
	hydrateConfigFromFold(cfg, FoldEntriesV4(entries))
	return nil
}

// PersistWorldSkeleton builds and atomically persists a zero-plaintext SBWS01
// skeleton under st.CachePath/world_skel/<eid2>.bin strictly when:
//   - st.AllowWrite is true and MEMLEDGER_NO_SKELETON != 1 (P1-8)
//   - ctx.Err() == nil
//   - S1 == S2 (double-sampled state_root before and after scan, closing R8!)
//   - ALL active governance ConfigRefs fit in <= 16 refs (entity.tenant FIRST) and read cleanly (P0-2)
//   - ALL visible rows and referenced winning amends map and hash cleanly (P1-2, P1-3)
//
// NEVER writes anything into the target/peer home directory (R11).
func PersistWorldSkeleton(
	ctx context.Context,
	st SkeletonStore,
	targetHome *store.Home,
	cfg ConfigV3,
	base *WorldBase,
	s1 StateRoot,
	listing *LedgerListing,
	cacheable bool,
	scanStarted time.Time,
	hooks *SkeletonTestHooks,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if skeletonDisabledByEnv() || !cacheable || !st.configured() || !st.AllowWrite || targetHome == nil || base == nil || listing == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return nil
	}
	if len(base.LedgerHead()) > 64 {
		return nil
	}
	if hooks != nil && hooks.AfterScan != nil {
		hooks.AfterScan()
	}
	// R8: Re-sample state_root S2 AFTER scan/fold; abort persistence if anything changed!
	s2, _, cacheable2, err := ComputeStateRoot(ctx, targetHome, cfg)
	if err != nil || !cacheable2 || s2 != s1 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return nil
	}
	keys, ok, err := loadOrCreateSBWSKeys(st, true)
	if err != nil || !ok {
		return nil
	}

	fileIdxByRel := make(map[string]uint32, len(listing.Files))
	for i, f := range listing.Files {
		fileIdxByRel[f] = uint32(i)
	}
	entryFileIdx := func(e EntryV4) (uint32, bool) {
		rel := strings.TrimPrefix(filepath.ToSlash(e.RelPath), "entries/")
		idx, ok := fileIdxByRel[rel]
		return idx, ok
	}
	contentHMACForIdx := map[uint32][32]byte{}
	getContentHMAC := func(fIdx uint32) ([32]byte, bool) {
		if h, ok := contentHMACForIdx[fIdx]; ok {
			return h, true
		}
		if int(fIdx) >= len(listing.Files) {
			return [32]byte{}, false
		}
		raw, err := store.ReadRegularBounded(targetHome.Root(), path.Join("entries", listing.Files[fIdx]), maxEntryBytes)
		if err != nil {
			return [32]byte{}, false
		}
		h := keys.contentHMAC(raw)
		contentHMACForIdx[fIdx] = h
		return h, true
	}

	sf := base.ScopedFold()
	fold := sf.Fold()
	amend := sf.Amend()
	scope := sf.Scope()
	si, sErr := base.ensureSlotIndex(ctx)
	if sErr != nil {
		return nil
	}

	// P0-2: Build ConfigRefs for ALL active human-governed entity.* entries,
	// writing entity.tenant FIRST and ABORTING persistence if ANY governance
	// entry exceeds the 16-ref cap, lacks a file_idx, or fails content_hmac!
	type govItem struct {
		entry EntryV4
		field uint32
	}
	var tenantGov []govItem
	var otherGov []govItem
	for _, e := range fold.ActiveEntries {
		if e.Erased || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		if isReservedEntitySubjectKey(e.SubjectKey) && e.KeyBy != "" && e.KeyBy != "given" {
			continue
		}
		if !isHumanEntityGovernanceProvenance(e.Provenance) {
			continue
		}
		switch e.SubjectKey {
		case "entity.tenant":
			tenantGov = append(tenantGov, govItem{entry: e, field: sbwsCfgTenant})
		case "entity.name":
			otherGov = append(otherGov, govItem{entry: e, field: sbwsCfgName})
		case "entity.lifecycle", "entity.succeeded_by":
			otherGov = append(otherGov, govItem{entry: e, field: sbwsCfgLifecycle})
		case "entity.anchors":
			otherGov = append(otherGov, govItem{entry: e, field: sbwsCfgAnchors})
		}
	}
	allGov := make([]govItem, 0, len(tenantGov)+len(otherGov))
	allGov = append(allGov, tenantGov...)
	allGov = append(allGov, otherGov...)
	var cfgRefs []sbwsConfigRef
	seenCfgIdx := map[uint32]bool{}
	for _, g := range allGov {
		fIdx, ok := entryFileIdx(g.entry)
		if !ok {
			return nil // P0-2: abort persistence on unrepresentable governance entry
		}
		if seenCfgIdx[fIdx] {
			continue
		}
		if len(cfgRefs) >= sbws01MaxConfigRefs {
			return nil // P0-2: NEVER drop a governance entry (e.g. entity.tenant)
		}
		ch, ok := getContentHMAC(fIdx)
		if !ok {
			return nil // P0-2: abort persistence on read error
		}
		seenCfgIdx[fIdx] = true
		cfgRefs = append(cfgRefs, sbwsConfigRef{FileIdx: fIdx, Field: g.field, ContentHMAC: ch})
	}

	// P1-2: Map each target to its ACTUAL winning amend entry from ApplyAmendmentsWithGovernance
	// (never hash-order last in fold.Canonical!).
	byID := sf.byID
	amendFileByTarget := make(map[string]uint32, len(amend.KeyAmendIDByTarget))
	for targetID, winAmendID := range amend.KeyAmendIDByTarget {
		ae, exists := byID[winAmendID]
		if !exists {
			return nil // P1-2: abort if winning amend cannot be resolved
		}
		fIdx, ok := entryFileIdx(ae)
		if !ok {
			return nil
		}
		amendFileByTarget[targetID] = fIdx
	}

	conflictGroupByID := map[string]uint32{}
	counterpartHiddenByID := map[string]bool{}
	for gi, grp := range sf.ConflictGroups() {
		gNum := uint32(gi + 1)
		for _, id := range grp.VisibleEntryIDs {
			if conflictGroupByID[id] == 0 {
				conflictGroupByID[id] = gNum
			}
			if grp.CounterpartHidden {
				counterpartHiddenByID[id] = true
			}
		}
	}

	reviewed := map[string]bool{}
	for _, e := range fold.Canonical {
		if e.Erased || fold.SupersededSet[e.ID] {
			continue
		}
		if e.Kind == "annotation" && e.Annotates != "" && slices.Contains(e.Tags, "reviewed") {
			if target, ok := byID[e.Annotates]; ok {
				if humanTrustTier(e, base.hasCtrl) < humanTrustTier(target, base.hasCtrl) {
					continue
				}
			}
			reviewed[e.Annotates] = true
		}
	}
	splitSlotEntry := map[string]bool{}
	if si != nil {
		for _, sl := range si.Slots {
			if sl.Split {
				splitSlotEntry[sl.Head] = true
				for _, id := range sl.SplitHeads {
					splitSlotEntry[id] = true
				}
				for _, id := range sl.Chain {
					splitSlotEntry[id] = true
				}
			}
		}
	}
	explicitConflictEntry := map[string]bool{}
	for _, e := range fold.Canonical {
		if e.Erased || fold.SupersededSet[e.ID] {
			continue
		}
		for _, cid := range e.ConflictsWith {
			if cid != "" && !fold.SupersededSet[cid] {
				explicitConflictEntry[e.ID] = true
				explicitConflictEntry[cid] = true
			}
		}
	}

	// Only write rows passing AllowsEntry (zero out-of-scope row count leakage!).
	// P1-3: ABORT persistence if ANY visible row fails file_idx or content_hmac!
	type pendingRow struct {
		entry EntryV4
		row   sbwsRow
	}
	var pending []pendingRow
	rowIndexByID := map[string]uint32{}
	referencedAmends := map[uint32]bool{}
	var warnBits uint32
	if scope == nil && slices.Contains(fold.Warnings, WarnDanglingRef) {
		warnBits |= sbwsWarnDanglingRef
	}

	for _, e := range fold.Canonical {
		if err := ctx.Err(); err != nil {
			return nil
		}
		// P1-1: Track invisible-Unicode warning across ALL scope-allowed canonical entries
		// (including amend, observation, and erased entries) matching ScopeFold 100%!
		if len(e.InvisibleTags) > 0 && sf.Allows(e) {
			warnBits |= sbwsWarnInvisibleUnicode
		}
		// P1-1: Track whether any canonical entry links to a session (LinkedEntries parity).
		if warnBits&sbwsWarnHasSessionLinks == 0 {
			for _, ref := range e.EvidenceRefs {
				if strings.HasPrefix(ref, "session:") {
					warnBits |= sbwsWarnHasSessionLinks
					break
				}
			}
		}
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		if !sf.Allows(e) {
			continue
		}
		fIdx, ok := entryFileIdx(e)
		if !ok {
			return nil // P1-3: NEVER persist an incomplete skeleton
		}
		ch, ok := getContentHMAC(fIdx)
		if !ok {
			return nil // P1-3: NEVER persist an incomplete skeleton
		}
		var flags uint32
		if fold.SupersededSet[e.ID] {
			flags |= sbwsRowSuperseded
		} else {
			flags |= sbwsRowActive
		}
		if fold.ContestedSet[e.ID] {
			flags |= sbwsRowContested
		}
		if e.EffectiveTemporalLaw() == "state" {
			flags |= sbwsRowState
		} else {
			flags |= sbwsRowGrain
		}
		var revUnix int64
		if e.ReviewAt != "" {
			if rt, pErr := ParseReviewAt(e.ReviewAt); pErr == nil {
				flags |= sbwsRowHasReviewAt
				if dateOnlyPattern.MatchString(strings.TrimSpace(e.ReviewAt)) {
					flags |= sbwsRowReviewDateOnly
				}
				revUnix = rt.UTC().Unix()
			}
		}
		if slices.Contains(e.Tags, "reviewed") || reviewed[e.ID] {
			flags |= sbwsRowReviewed
		}
		if counterpartHiddenByID[e.ID] {
			flags |= sbwsRowCounterpartHidden
		}

		effKey := EffectiveSubjectKey(e, amend)
		canonKey := ""
		if si != nil && si.DSU != nil && effKey != "" {
			canonKey = si.DSU.Canonical(effKey)
		} else if effKey != "" {
			canonKey = NormalizeSlotKey(effKey)
		}
		amIdx := sbws01NoIdx
		if idx, has := amendFileByTarget[e.ID]; has {
			amIdx = idx
			referencedAmends[idx] = true
		}

		var atMs int64
		if ts := entryEffectiveTime(e); !ts.IsZero() {
			atMs = ts.UnixMilli()
		}

		r := sbwsRow{
			FileIdx:          fIdx,
			RowFlags:         flags,
			ReviewAtUnix:     revUnix,
			ConflictGroup:    conflictGroupByID[e.ID],
			ShadowHeadRow:    sbws01NoIdx,
			AmendFileIdx:     amIdx,
			SlotHMAC:         keys.slotHMAC(cfg.EntityID, canonKey),
			Prefix1HMAC:      keys.prefix1HMAC(effKey),
			GivenPrefix1HMAC: keys.prefix1HMAC(e.KeyGiven),
			TopicHMAC:        keys.topicHMAC(e.Topic),
			ScopeHMAC:        keys.entryScopeHMAC(e.Scope),
			ContentHMAC:      ch,
			AtUnixMs:         atMs,
		}
		rowIndexByID[e.ID] = uint32(len(pending))
		pending = append(pending, pendingRow{entry: e, row: r})
	}

	// Second pass: link ShadowHeadRow & strict-dismiss flags strictly within visible rows.
	rows := make([]sbwsRow, 0, len(pending)+len(referencedAmends))
	for _, pr := range pending {
		r := pr.row
		e := pr.entry
		if si != nil && si.ShadowFolded != nil {
			if headID := si.ShadowFolded[e.ID]; headID != "" {
				r.RowFlags |= sbwsRowShadowFolded
				if head, ok := byID[headID]; ok {
					kE := canonExactKey(GivenSubjectKey(e, amend))
					kH := canonExactKey(GivenSubjectKey(head, amend))
					explicitSlot := kE != "" && kH != "" && (kE == kH || slotEntryIsExplicitlyAliased(kE, kH, amend))
					sameScope := head.Scope == e.Scope
					trustOK := humanTrustTier(head, base.hasCtrl) >= humanTrustTier(e, base.hasCtrl)
					contested := explicitConflictEntry[e.ID] || explicitConflictEntry[head.ID] ||
						splitSlotEntry[e.ID] || splitSlotEntry[head.ID]
					if explicitSlot && sameScope && trustOK && !contested {
						r.RowFlags |= sbwsRowStrictDismissed
					}
					if hRow, vis := rowIndexByID[headID]; vis {
						r.ShadowHeadRow = hRow
					}
				}
			}
		}
		rows = append(rows, r)
	}

	// P1-2: Append verified amend HMAC rows (RowFlags == 0) for every referenced winning amend.
	amendIdxs := make([]uint32, 0, len(referencedAmends))
	for fIdx := range referencedAmends {
		amendIdxs = append(amendIdxs, fIdx)
	}
	slices.Sort(amendIdxs)
	for _, fIdx := range amendIdxs {
		ch, ok := getContentHMAC(fIdx)
		if !ok {
			return nil // P1-2 / P1-3: abort if winning amend cannot be hashed
		}
		rows = append(rows, sbwsRow{
			FileIdx:       fIdx,
			RowFlags:      0,
			ShadowHeadRow: sbws01NoIdx,
			AmendFileIdx:  sbws01NoIdx,
			ContentHMAC:   ch,
		})
	}

	var hdrFlags uint32
	if base.hasCtrl {
		hdrFlags |= sbwsFlagHasControllers
	}
	if scope != nil {
		hdrFlags |= sbwsFlagRestricted
	}
	if scanStarted.IsZero() {
		scanStarted = time.Now()
	}
	hdr := sbwsHeader{
		FoldRev:         FoldRev,
		ProjRev:         sbws01ProjRev,
		Flags:           hdrFlags,
		BuiltAtUnixNano: scanStarted.UnixNano(),
		KeyID:           keys.keyID,
		EIDHMAC:         keys.eidHMAC(cfg.EntityID),
		StateRoot:       s1,
		ScopeHMAC:       keys.scopeHMAC(scope),
		LedgerHead:      base.LedgerHead(),
		ListingCount:    uint32(len(listing.Files)),
		WarnBits:        warnBits,
		TotalFolded:     uint32(sf.FoldedCount()),
	}

	bin, err := encodeSkeleton(hdr, cfgRefs, rows, keys)
	if err != nil {
		return nil
	}

	// P1-8: Atomic pinned write inside world_skel/ (symlink-safe).
	skelRoot, err := openPinnedSkelDir(st.CachePath, true)
	if err != nil {
		return nil
	}
	defer skelRoot.Close()

	var randSuffix [8]byte
	_, _ = rand.Read(randSuffix[:])
	tmpName := ".tmp-sbws-" + hex.EncodeToString(randSuffix[:])
	dstName := skeletonFileName(keys, cfg.EntityID)
	f, err := skelRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil
	}
	if _, err := f.Write(bin); err != nil {
		_ = f.Close()
		_ = skelRoot.Remove(tmpName)
		return nil
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = skelRoot.Remove(tmpName)
		return nil
	}
	if err := f.Close(); err != nil {
		_ = skelRoot.Remove(tmpName)
		return nil
	}
	if err := skelRoot.Rename(tmpName, dstName); err != nil {
		_ = skelRoot.Remove(tmpName)
		return nil
	}
	return nil
}

func rowMatchesExactFilter(r sbwsRow, sv *SkeletonView, v WorldViewSpec) bool {
	if v.Topic != "" && r.TopicHMAC != sv.keys.topicHMAC(v.Topic) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v.Layer)) {
	case "state":
		if r.RowFlags&sbwsRowState == 0 {
			return false
		}
	case "grain":
		if r.RowFlags&sbwsRowGrain == 0 {
			return false
		}
	}
	if sc := strings.TrimSpace(v.Scope); sc != "" && !strings.HasSuffix(sc, ":*") {
		if r.ScopeHMAC != sv.keys.entryScopeHMAC(sc) {
			return false
		}
	}
	return true
}

func canExactCountViewFromRows(v WorldViewSpec) bool {
	return v.Subject == "" && v.SubjectPrefix == "" && v.Model == "" && v.Role == "" &&
		!strings.HasSuffix(strings.TrimSpace(v.Scope), ":*")
}

// ProjectFromSkeleton executes the SBWS01 O(k) hot path (§2.5.5) with strict
// hot-equals-cold parity (P1-1):
//   - selects candidate rows via HMAC (strict superset of matches), plus all contested
//     rows when needed for exact multi-group conflict reconstruction
//   - preads & verifies L1 address + content_hmac for every entry and winning amend (P1-2)
//   - uses the exact same shared projection helpers as WorldBase.Project
//   - returns (views, loadedEntries, laws, usedHotPath, error); falls back transparently
//     to cold LoadLedger on focus views, >2000 candidates, hidden-counterpart conflicts,
//     unresolved scoped evidence refs, or pread corruption (quarantining the bad skeleton).
func (s *Service) ProjectFromSkeleton(
	ctx context.Context,
	h *store.Home,
	cfg ConfigV3,
	sv *SkeletonView,
	listing *LedgerListing,
	scope *PeerScope,
	views []WorldViewSpec,
	asOf WorldAsOf,
) ([]WorldViewResult, []EntryV4, LawLedger, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, LawLedger{}, false, err
	}
	if sv == nil || listing == nil || !sv.CheckScope(scope) {
		return nil, nil, LawLedger{}, false, nil
	}
	// Any view requesting focus falls back to cold path (§2.5.5).
	// If any view requests sessions AND entries have session: links, fall back cold so
	// SessionSummary.LinkedEntries matches cold fold.Canonical 100% identically (P1-1).
	for _, v := range views {
		if v.hasPart(PartFocus) {
			return nil, nil, LawLedger{}, false, nil
		}
		if v.hasPart(PartSessions) && (scope == nil || scope.SessionsAllowed()) && sv.Header.WarnBits&sbwsWarnHasSessionLinks != 0 {
			return nil, nil, LawLedger{}, false, nil
		}
	}

	// Build amend HMAC verification index from RowFlags == 0 rows (P1-2),
	// track contested rows, and count total active/superseded rows.
	amendHMACByFileIdx := map[uint32][32]byte{}
	var contestedRowIdxs []int
	var supersededRowIdxs []int
	anyCounterpartHidden := false
	totalSkelActive := 0
	totalSkelFolded := 0
	for ri, r := range sv.Rows {
		if r.RowFlags == 0 {
			amendHMACByFileIdx[r.FileIdx] = r.ContentHMAC
			continue
		}
		if r.RowFlags&sbwsRowActive != 0 {
			totalSkelActive++
			if r.RowFlags&sbwsRowContested != 0 {
				contestedRowIdxs = append(contestedRowIdxs, ri)
				if r.RowFlags&sbwsRowCounterpartHidden != 0 {
					anyCounterpartHidden = true
				}
			}
		} else if r.RowFlags&sbwsRowSuperseded != 0 {
			totalSkelFolded++
			supersededRowIdxs = append(supersededRowIdxs, ri)
		}
	}

	needContestedGlobal := false
	for _, v := range views {
		if v.hasPart(PartContested) || v.hasPart(PartActive) {
			needContestedGlobal = true
			break
		}
	}
	// If any visible contested row has a hidden out-of-scope counterpart, fall back
	// to cold fold so multi-group Reason/Key/CounterpartHidden match 100% identically.
	if needContestedGlobal && anyCounterpartHidden {
		return nil, nil, LawLedger{}, false, nil
	}

	candRows := map[int]bool{}
	if needContestedGlobal {
		for _, ri := range contestedRowIdxs {
			candRows[ri] = true
		}
		if len(candRows) > sbws01MaxHotCands {
			return nil, nil, LawLedger{}, false, nil
		}
	}

	for _, v := range views {
		wantDue := v.hasPart(PartDue)
		wantCont := v.hasPart(PartContested)
		wantAct := v.hasPart(PartActive)
		wantGrain := v.hasPart(PartGrain)
		exactCount := canExactCountViewFromRows(v)
		needCountRows := !exactCount // must pread matching active+superseded rows for exact TotalActive/TotalFolded

		if !wantDue && !wantCont && !wantAct && !wantGrain && !needCountRows {
			continue
		}
		var wantPref1H [16]byte
		seg1, canNarrowPref := hasFullFirstSegment(v.SubjectPrefix)
		if canNarrowPref {
			wantPref1H = hmac16(sv.keys.kPrefix1, []byte(seg1))
		}
		for ri, r := range sv.Rows {
			if r.RowFlags == 0 {
				continue
			}
			if !rowMatchesExactFilter(r, sv, v) {
				continue
			}
			if canNarrowPref && r.Prefix1HMAC != wantPref1H && r.GivenPrefix1HMAC != wantPref1H {
				continue
			}
			if r.RowFlags&sbwsRowSuperseded != 0 {
				if needCountRows {
					candRows[ri] = true
					if len(candRows) > sbws01MaxHotCands {
						return nil, nil, LawLedger{}, false, nil
					}
				}
				continue
			}
			if r.RowFlags&sbwsRowActive == 0 {
				continue
			}
			keep := needCountRows
			if wantAct && (r.RowFlags&sbwsRowState != 0) {
				keep = true
			}
			if wantGrain && (r.RowFlags&sbwsRowGrain != 0) {
				keep = true
			}
			if wantCont && (r.RowFlags&sbwsRowContested != 0) {
				keep = true
			}
			if wantDue && (r.RowFlags&sbwsRowHasReviewAt != 0) &&
				(r.RowFlags&sbwsRowReviewed == 0) &&
				(r.RowFlags&sbwsRowStrictDismissed == 0) {
				keep = true
			}
			if keep {
				candRows[ri] = true
				if len(candRows) > sbws01MaxHotCands {
					return nil, nil, LawLedger{}, false, nil
				}
			}
		}
	}

	// Include visible shadow heads referenced by candidate due rows.
	extraRows := map[int]bool{}
	for ri := range candRows {
		if sh := sv.Rows[ri].ShadowHeadRow; sh != sbws01NoIdx && int(sh) < len(sv.Rows) {
			extraRows[int(sh)] = true
		}
	}
	for ri := range extraRows {
		candRows[ri] = true
	}
	if len(candRows) > sbws01MaxHotCands {
		return nil, nil, LawLedger{}, false, nil
	}

	policy, err := s.PolicyFor(h)
	if err != nil {
		return nil, nil, LawLedger{}, false, err
	}
	vOpts, err := buildVerifyOptsForTarget(h, cfg)
	if err != nil {
		return nil, nil, LawLedger{}, false, err
	}

	rowIndices := make([]int, 0, len(candRows))
	for ri := range candRows {
		rowIndices = append(rowIndices, ri)
	}
	slices.Sort(rowIndices)

	loadedEntries := make([]EntryV4, 0, len(rowIndices))
	entryByRow := make(map[int]EntryV4, len(rowIndices))
	entryByID := make(map[string]EntryV4, len(rowIndices))
	amendFiles := map[uint32]bool{}

	preadRow := func(ri int) (EntryV4, bool, error) {
		if e, already := entryByRow[ri]; already {
			return e, true, nil
		}
		if err := ctx.Err(); err != nil {
			return EntryV4{}, false, err
		}
		r := sv.Rows[ri]
		if int(r.FileIdx) >= len(listing.Files) {
			quarantineSkeletonInPinnedDir(sv.cachePath, sv.baseName, sv.allowWrite)
			return EntryV4{}, false, nil
		}
		e, rdErr := verifyAndReadSkeletonEntry(h, cfg, listing.Files[r.FileIdx], r.ContentHMAC, sv.keys, vOpts)
		if rdErr != nil {
			quarantineSkeletonInPinnedDir(sv.cachePath, sv.baseName, sv.allowWrite)
			return EntryV4{}, false, nil
		}
		entryByRow[ri] = e
		// First-wins parity on duplicate entry IDs matching ScopeFold (P1-1).
		if _, exists := entryByID[e.ID]; !exists {
			entryByID[e.ID] = e
		}
		loadedEntries = append(loadedEntries, e)
		if r.AmendFileIdx != sbws01NoIdx {
			amendFiles[r.AmendFileIdx] = true
		}
		return e, true, nil
	}

	for _, ri := range rowIndices {
		if _, ok, rErr := preadRow(ri); rErr != nil {
			return nil, nil, LawLedger{}, false, rErr
		} else if !ok {
			return nil, nil, LawLedger{}, false, nil
		}
	}

	// If any PartActive candidate has parents (revisions > 1) OR scope != nil has
	// entry: evidence refs not yet in entryByID, pread visible superseded rows
	// when bounded (<= 256), else cleanly fall back cold for 100% parity (P1-1).
	needAncestors := false
	needAllVisibleCheck := false
	wantAnyActive := false
	for _, v := range views {
		if v.hasPart(PartActive) {
			wantAnyActive = true
			break
		}
	}
	for _, ri := range rowIndices {
		r := sv.Rows[ri]
		if r.RowFlags&sbwsRowActive == 0 {
			continue
		}
		e := entryByRow[ri]
		if wantAnyActive && e.EffectiveTemporalLaw() == "state" && len(e.Parents()) > 0 {
			needAncestors = true
		}
		if scope != nil && len(e.EvidenceRefs) > 0 {
			for _, ref := range e.EvidenceRefs {
				if tid, ok := strings.CutPrefix(ref, "entry:"); ok {
					if _, seen := entryByID[tid]; !seen {
						needAllVisibleCheck = true
					}
				} else if IsEntryID(ref) {
					if _, seen := entryByID[ref]; !seen {
						needAllVisibleCheck = true
					}
				}
			}
		}
	}
	if needAncestors {
		if len(supersededRowIdxs) > 256 || len(entryByRow)+len(supersededRowIdxs) > sbws01MaxHotCands {
			return nil, nil, LawLedger{}, false, nil
		}
		for _, ri := range supersededRowIdxs {
			if _, ok, rErr := preadRow(ri); rErr != nil {
				return nil, nil, LawLedger{}, false, rErr
			} else if !ok {
				return nil, nil, LawLedger{}, false, nil
			}
		}
	}
	if needAllVisibleCheck {
		// Checking whether an arbitrary entry:<id> ref exists in visible entries requires
		// all visible IDs; fall back cleanly to cold on this rare scoped edge case.
		return nil, nil, LawLedger{}, false, nil
	}

	// P1-2: Read & verify referenced winning amend files with full content_hmac + L1 address check!
	amendFileList := make([]uint32, 0, len(amendFiles))
	for fIdx := range amendFiles {
		amendFileList = append(amendFileList, fIdx)
	}
	slices.Sort(amendFileList)
	var amendEntries []EntryV4
	for _, fIdx := range amendFileList {
		if int(fIdx) >= len(listing.Files) {
			quarantineSkeletonInPinnedDir(sv.cachePath, sv.baseName, sv.allowWrite)
			return nil, nil, LawLedger{}, false, nil
		}
		wantHMAC, hasHMAC := amendHMACByFileIdx[fIdx]
		if !hasHMAC {
			quarantineSkeletonInPinnedDir(sv.cachePath, sv.baseName, sv.allowWrite)
			return nil, nil, LawLedger{}, false, nil
		}
		ae, rdErr := verifyAndReadSkeletonEntry(h, cfg, listing.Files[fIdx], wantHMAC, sv.keys, vOpts)
		if rdErr != nil {
			quarantineSkeletonInPinnedDir(sv.cachePath, sv.baseName, sv.allowWrite)
			return nil, nil, LawLedger{}, false, nil
		}
		amendEntries = append(amendEntries, ae)
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	amend := ApplyAmendmentsWithGovernance(amendEntries, hasCtrl)

	// Reconstruct exact multi-group ScopedConflictGroups from pread contested rows (P1-1).
	var scopedConflictGroups []ScopedConflictGroup
	if needContestedGlobal && len(contestedRowIdxs) > 0 {
		contestedEntries := make([]EntryV4, 0, len(contestedRowIdxs))
		for _, ri := range contestedRowIdxs {
			contestedEntries = append(contestedEntries, entryByRow[ri])
		}
		subFold := FoldEntriesV4(contestedEntries)
		// Under PeerScope, ConflictSupersedeFork preserves parent Key iff parent is visible in scope!
		// Pread visible superseded rows (when bounded) so we know exact parent visibility.
		hasFork := false
		if scope != nil {
			for _, g := range subFold.ConflictGroups {
				if g.Reason == ConflictSupersedeFork {
					hasFork = true
					break
				}
			}
		}
		if hasFork && !needAncestors {
			if len(supersededRowIdxs) > 256 || len(entryByRow)+len(supersededRowIdxs) > sbws01MaxHotCands {
				return nil, nil, LawLedger{}, false, nil
			}
			for _, ri := range supersededRowIdxs {
				if _, ok, rErr := preadRow(ri); rErr != nil {
					return nil, nil, LawLedger{}, false, rErr
				} else if !ok {
					return nil, nil, LawLedger{}, false, nil
				}
			}
		}
		subSF := ScopeFold(subFold, amend, scope)
		scopedConflictGroups = slices.Clone(subSF.ConflictGroups())
		if hasFork {
			forkKeys := make([]string, 0)
			for _, g := range subFold.ConflictGroups {
				if g.Reason == ConflictSupersedeFork {
					forkKeys = append(forkKeys, g.Key)
				}
			}
			fi := 0
			for gi := range scopedConflictGroups {
				if scopedConflictGroups[gi].Reason == ConflictSupersedeFork {
					if fi < len(forkKeys) {
						rawKey := forkKeys[fi]
						fi++
						if !scopedConflictGroups[gi].CounterpartHidden {
							if parent, ok := entryByID[rawKey]; ok && scope.AllowsEntry(parent, EffectiveSubjectKey(parent, amend)) {
								scopedConflictGroups[gi].Key = rawKey
							}
						}
					}
				}
			}
		}
	}

	contestedSet := make(map[string]bool, len(contestedRowIdxs))
	for _, ri := range contestedRowIdxs {
		if e, ok := entryByRow[ri]; ok {
			contestedSet[e.ID] = true
		}
	}

	// Read laws live (never cached in skeleton).
	laws, lErr := ReadLawsTolerant(h, cfg)
	if lErr != nil && laws.Head == "" {
		return nil, nil, LawLedger{}, false, lErr
	}

	// Live sessions loaded lazily at most once per entity across views (cloned per P2).
	var sessionsLoaded bool
	var cachedSessions []SessionSummary
	var sessionsRecent5 []SessionSummary

	asOfNow := asOf.Instant
	if asOf.Zone != nil {
		asOfNow = asOfNow.In(asOf.Zone)
	}

	// P1-7: Mirror ScopeFold.FilterEvidenceRefs identically, including bare hidden entry IDs!
	filterEvidence := func(refs []string) []string {
		if len(refs) == 0 || scope == nil {
			return refs
		}
		allowSess := scope.SessionsAllowed()
		var out []string
		for _, ref := range refs {
			if strings.HasPrefix(ref, "session:") {
				if !allowSess {
					continue
				}
				out = append(out, ref)
				continue
			}
			if tid, ok := strings.CutPrefix(ref, "entry:"); ok {
				e, exists := entryByID[tid]
				if !exists || !scope.AllowsEntry(e, EffectiveSubjectKey(e, amend)) {
					continue
				}
				out = append(out, ref)
				continue
			}
			if IsEntryID(ref) {
				e, exists := entryByID[ref]
				if !exists || !scope.AllowsEntry(e, EffectiveSubjectKey(e, amend)) {
					continue
				}
				out = append(out, ref)
				continue
			}
			out = append(out, ref)
		}
		return out
	}

	results := make([]WorldViewResult, 0, len(views))
	for _, v := range views {
		if err := ctx.Err(); err != nil {
			return nil, nil, LawLedger{}, false, err
		}
		want := map[WorldPartition]bool{}
		for _, p := range v.Partitions {
			want[p] = true
		}
		var omitted []WorldPartition
		for _, p := range allWorldParts {
			if !want[p] {
				omitted = append(omitted, p)
			}
		}
		entryMatchesView := func(e EntryV4) bool {
			if e.Erased || e.Kind == "observation" || e.Kind == "amend" {
				return false
			}
			effKey := EffectiveSubjectKey(e, amend)
			if scope != nil && !scope.AllowsEntry(e, effKey) {
				return false
			}
			if v.Topic != "" && e.Topic != v.Topic {
				return false
			}
			if !matchesLayerFilter(e.EffectiveTemporalLaw(), v.Layer) {
				return false
			}
			if !matchesScopeFilter(e.Scope, v.Scope) || !matchesModelFilter(e.Model, v.Model) || !matchesRoleFilter(e.ActorRole, v.Role) {
				return false
			}
			if v.SubjectPrefix != "" && !matchesEntrySubjectPrefixWithAmend(e, amend, v.SubjectPrefix) {
				return false
			}
			if v.Subject != "" && !matchesSubjectFilter(effKey, e, v.Subject) {
				return false
			}
			return true
		}

		res := WorldViewResult{
			Name:    v.Name,
			Omitted: omitted,
		}
		hasViewFilter := v.Topic != "" || v.Subject != "" || v.SubjectPrefix != "" ||
			v.Layer != "" || v.Scope != "" || v.Model != "" || v.Role != ""

		// P1-1: Exact TotalActive and TotalFolded independent of other requested views!
		if !hasViewFilter {
			res.TotalActive = totalSkelActive
			if scope == nil && sv.Header.ProjRev >= 2 {
				res.TotalFolded = int(sv.Header.TotalFolded)
			} else {
				res.TotalFolded = totalSkelFolded
			}
		} else if canExactCountViewFromRows(v) {
			for _, r := range sv.Rows {
				if r.RowFlags == 0 || !rowMatchesExactFilter(r, sv, v) {
					continue
				}
				if r.RowFlags&sbwsRowActive != 0 {
					res.TotalActive++
				} else if r.RowFlags&sbwsRowSuperseded != 0 {
					res.TotalFolded++
				}
			}
		} else {
			for _, ri := range rowIndices {
				r := sv.Rows[ri]
				if r.RowFlags == 0 {
					continue
				}
				e := entryByRow[ri]
				if !entryMatchesView(e) {
					continue
				}
				if r.RowFlags&sbwsRowActive != 0 {
					res.TotalActive++
				} else if r.RowFlags&sbwsRowSuperseded != 0 {
					res.TotalFolded++
				}
			}
		}

		// 1. Contested entries (shared projection logic)
		conflictMap := map[string][]string{}
		if want[PartContested] || want[PartActive] {
			res.Contested, conflictMap = projectContestedForView(scopedConflictGroups, entryByID, amend, entryMatchesView, want[PartContested], policy)
		}

		// 2 & 3. Contested laws & Standing laws (shared projection logic)
		if want[PartContestedLaws] || want[PartContested] || want[PartLaws] {
			lawsByScope, contestedLaws := projectLawsForView(laws, v, scope, want[PartLaws], want[PartContestedLaws] || want[PartContested], policy)
			if len(contestedLaws) > 0 {
				res.ContestedLaws = contestedLaws
			}
			if len(lawsByScope) > 0 {
				res.LawsByScope = lawsByScope
			}
		}

		// 4. Due reviews calibrated against fixed asOf
		if want[PartDue] {
			win, wErr := newDueReviewWindowInZone(v.DueWithin, v.DueBefore, asOfNow, asOf.Zone)
			if wErr == nil {
				for _, ri := range rowIndices {
					r := sv.Rows[ri]
					if r.RowFlags&sbwsRowActive == 0 || r.RowFlags&sbwsRowHasReviewAt == 0 || r.RowFlags&sbwsRowReviewed != 0 || r.RowFlags&sbwsRowStrictDismissed != 0 {
						continue
					}
					e := entryByRow[ri]
					if !entryMatchesView(e) {
						continue
					}
					days, ok := win.match(e.ReviewAt)
					if !ok {
						continue
					}
					foldedInto := ""
					if r.ShadowHeadRow != sbws01NoIdx {
						if head, ok := entryByRow[int(r.ShadowHeadRow)]; ok {
							if scope == nil || scope.AllowsEntry(head, EffectiveSubjectKey(head, amend)) {
								foldedInto = head.ID
							}
						}
					}
					title, _ := NormalizeInvisibleUnicode(policy.Redact(e.Title).Text)
					redKey, _ := NormalizeInvisibleUnicode(policy.Redact(EffectiveSubjectKey(e, amend)).Text)
					res.DueReviews = append(res.DueReviews, DueReview{
						ID:         e.ID,
						Kind:       e.Kind,
						Topic:      e.Topic,
						SubjectKey: redKey,
						Title:      title,
						ReviewAt:   e.ReviewAt,
						DaysUntil:  days,
						Overdue:    days < 0,
						Scope:      e.Scope,
						FoldedInto: foldedInto,
					})
				}
				slices.SortFunc(res.DueReviews, func(a, b DueReview) int {
					if a.DaysUntil != b.DaysUntil {
						return a.DaysUntil - b.DaysUntil
					}
					return strings.Compare(a.ID, b.ID)
				})
			}
		}

		effLimit := effectiveViewLimit(v.Limit)

		// 5. Active topics & grain (shared projection logic)
		if want[PartActive] || want[PartGrain] {
			byTopicRaw := map[string][]EntryV4{}
			var grainRaw []EntryV4
			uniqueSubjectCount := map[string]int{}
			for _, ri := range rowIndices {
				r := sv.Rows[ri]
				if r.RowFlags&sbwsRowActive == 0 {
					continue
				}
				e := entryByRow[ri]
				if !entryMatchesView(e) {
					continue
				}
				law := e.EffectiveTemporalLaw()
				effKey := EffectiveSubjectKey(e, amend)
				if law == "state" && effKey != "" && !contestedSet[e.ID] {
					uniqueSubjectCount[effKey]++
				}
				if law == "grain" {
					if want[PartGrain] {
						grainRaw = append(grainRaw, e)
					}
					continue
				}
				if !want[PartActive] {
					continue
				}
				t := e.Topic
				if t == "" {
					t = "unsorted"
				}
				byTopicRaw[t] = append(byTopicRaw[t], e)
			}
			if want[PartActive] {
				revsFn := func(e EntryV4) int {
					if len(e.Parents()) == 0 {
						return 1
					}
					if scope == nil {
						return countRevisions(e.ID, entryByID)
					}
					visited := map[string]bool{e.ID: true}
					queue := []string{e.ID}
					for len(queue) > 0 && len(visited) < 256 {
						cur := queue[0]
						queue = queue[1:]
						ce, ok := entryByID[cur]
						if !ok {
							continue
						}
						for _, parent := range ce.Parents() {
							if parent == "" || visited[parent] {
								continue
							}
							pe, pOK := entryByID[parent]
							if !pOK || !scope.AllowsEntry(pe, EffectiveSubjectKey(pe, amend)) {
								continue
							}
							visited[parent] = true
							queue = append(queue, parent)
						}
					}
					return len(visited)
				}
				var sTrunc bool
				res.Topics, sTrunc = projectStateTopicsForView(
					byTopicRaw, amend, conflictMap, contestedSet, uniqueSubjectCount,
					revsFn, filterEvidence, effLimit, policy,
				)
				if sTrunc {
					res.Truncated = true
				}
			}
			if want[PartGrain] && len(grainRaw) > 0 {
				var gTrunc bool
				res.Grain, gTrunc = projectGrainForView(grainRaw, amend, contestedSet, filterEvidence, effLimit, policy)
				if gTrunc {
					res.Truncated = true
				}
			}
		}

		// 6. Live sessions (shared topic/scope filtering & cloning, P1-1 & P2)
		if want[PartSessions] && (scope == nil || scope.SessionsAllowed()) {
			if !sessionsLoaded {
				ov, all := ListSessionsCached(h, cfg, nil, policy, 5, false)
				sessionsRecent5 = slices.Clone(ov.Recent)
				cachedSessions = slices.Clone(all)
				sessionsLoaded = true
			}
			matched := projectSessionsForView(cachedSessions, sessionsRecent5, v, hasViewFilter)
			if len(matched) > 0 {
				res.Focus = &WorldFocus{RecentSessions: matched}
			}
		}

		applyViewLimit(&res, effLimit)
		results = append(results, res)
	}

	SkeletonHotHits.Add(1)
	return results, loadedEntries, laws, true, nil
}
