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
	"time"

	"github.com/tynvik/sula-bio/internal/redact"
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
	sbws01ProjRev        = 1
	sbws01MaxAge         = 24 * time.Hour
	sbws01MaxHotCands    = 2000
	sbws01KeyFileName    = "world_skel.key"
	sbws01DirName        = "world_skel"
	sbws01MasterKeyBytes = 32
	sbws01KeyFileBytes   = 36 // 32B key + 4B CRC32C
	sbws01NoIdx          = ^uint32(0)

	// Header flags
	sbwsFlagHasControllers uint32 = 1 << 0
	sbwsFlagRestricted     uint32 = 1 << 1
	sbwsFlagValidMask      uint32 = sbwsFlagHasControllers | sbwsFlagRestricted

	// Row flags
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

	// Warning bits
	sbwsWarnInvisibleUnicode uint32 = 1 << 0
)

var (
	crc32Castagnoli = crc32.MakeTable(crc32.Castagnoli)

	skelBypassMu sync.RWMutex
	skelBypassed = map[string]bool{}
)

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

func loadOrCreateSBWSKeys(callerHome *store.Home, allowCreate bool) (sbwsKeys, bool, error) {
	if callerHome == nil || callerHome.PrivatePath() == "" || callerHome.CachePath() == "" {
		return sbwsKeys{}, false, nil
	}
	keyPath := filepath.Join(callerHome.PrivatePath(), sbws01KeyFileName)
	readKey := func() (sbwsKeys, bool, error) {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			if os.IsNotExist(err) {
				return sbwsKeys{}, false, nil
			}
			return sbwsKeys{}, false, err
		}
		if len(raw) != sbws01KeyFileBytes {
			return sbwsKeys{}, false, errors.New("corrupt world_skel.key length")
		}
		wantCRC := binary.LittleEndian.Uint32(raw[32:36])
		if crc32.Checksum(raw[:32], crc32Castagnoli) != wantCRC {
			return sbwsKeys{}, false, errors.New("corrupt world_skel.key CRC32C")
		}
		var master [32]byte
		copy(master[:], raw[:32])
		return deriveSBWSKeys(master), true, nil
	}
	if k, ok, err := readKey(); ok || err != nil {
		return k, ok, err
	}
	if !allowCreate || !callerHome.PotentiallyWritable() {
		return sbwsKeys{}, false, nil
	}
	// Create atomically with O_CREATE|O_EXCL, 0600.
	if err := os.MkdirAll(callerHome.PrivatePath(), 0o700); err != nil {
		return sbwsKeys{}, false, nil
	}
	var buf [sbws01KeyFileBytes]byte
	if _, err := rand.Read(buf[:32]); err != nil {
		return sbwsKeys{}, false, err
	}
	binary.LittleEndian.PutUint32(buf[32:36], crc32.Checksum(buf[:32], crc32Castagnoli))
	f, err := os.OpenFile(keyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return readKey()
		}
		// Read-only caller directory: gracefully skip skeleton.
		return sbwsKeys{}, false, nil
	}
	_, wErr := f.Write(buf[:])
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(keyPath)
		return sbwsKeys{}, false, nil
	}
	var master [32]byte
	copy(master[:], buf[:32])
	return deriveSBWSKeys(master), true, nil
}

func skeletonFilePath(callerHome *store.Home, keys sbwsKeys, entityID string) string {
	return filepath.Join(callerHome.CachePath(), sbws01DirName, keys.eid2(entityID)+".bin")
}

// DeleteWorldSkeleton removes any reader-side SBWS01 skeleton for entityID.
// Called immediately whenever a peer is Denied or Hidden so revoked metadata
// never lingers on the reader side (§2.5.1).
func DeleteWorldSkeleton(callerHome *store.Home, entityID string) {
	if callerHome == nil || entityID == "" || callerHome.CachePath() == "" {
		return
	}
	keys, ok, err := loadOrCreateSBWSKeys(callerHome, false)
	if err != nil || !ok {
		return
	}
	_ = os.Remove(skeletonFilePath(callerHome, keys, entityID))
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
	path       string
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

	// Encode ConfigRefs and Rows first so we can compute body_crc32c.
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

	// Encode 256-byte Header.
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
	// 216..248 reserved 0
	binary.LittleEndian.PutUint32(buf[248:252], bodyCRC)
	hdrCRC := crc32.Checksum(buf[0:252], crc32Castagnoli)
	binary.LittleEndian.PutUint32(buf[252:256], hdrCRC)

	// Trailing 32-byte MAC over Header || ConfigRefs || Rows.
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
	// Reserved header bytes 216..248 must be zero.
	if !isAllZero(data[216:248]) {
		return nil, errors.New("sbws01: non-zero reserved header bytes")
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

func quarantineSkeletonFile(p string) {
	if p == "" {
		return
	}
	dir := filepath.Dir(p)
	base := filepath.Base(p)
	// Keep at most 2 quarantined copies per eid2.
	if matches, err := filepath.Glob(filepath.Join(dir, base+".bad-*")); err == nil && len(matches) >= 2 {
		slices.Sort(matches)
		for _, old := range matches[:len(matches)-1] {
			_ = os.Remove(old)
		}
	}
	dst := fmt.Sprintf("%s.bad-%d", p, time.Now().UnixNano())
	if err := os.Rename(p, dst); err != nil {
		if rErr := os.Remove(p); rErr != nil {
			skelBypassMu.Lock()
			skelBypassed[p] = true
			skelBypassMu.Unlock()
		}
	}
}

func loadAndVerifySkeleton(
	callerHome *store.Home,
	entityID string,
	stateRoot StateRoot,
	listing *LedgerListing,
	now time.Time,
) (*SkeletonView, SkeletonState) {
	if skeletonDisabledByEnv() || callerHome == nil || entityID == "" || listing == nil {
		return nil, SkelAbsent
	}
	keys, ok, err := loadOrCreateSBWSKeys(callerHome, false)
	if err != nil || !ok {
		return nil, SkelAbsent
	}
	p := skeletonFilePath(callerHome, keys, entityID)
	skelBypassMu.RLock()
	bypassed := skelBypassed[p]
	skelBypassMu.RUnlock()
	if bypassed {
		return nil, SkelQuarantined
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, SkelAbsent
		}
		return nil, SkelAbsent
	}
	sv, err := decodeSkeletonRaw(raw, &keys)
	if err != nil {
		quarantineSkeletonFile(p)
		return nil, SkelQuarantined
	}
	sv.path = p
	wantEID := keys.eidHMAC(entityID)
	if !hmac.Equal(sv.Header.EIDHMAC[:], wantEID[:]) {
		quarantineSkeletonFile(p)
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

// SkeletonHydrator implements ConfigHydrator using reader-side SBWS01 skeletons
// so BindVerifiedHydrated can verify real Tenant/DisplayName/Lifecycle/Anchors
// via O(1) ConfigRef preads without full ledger scans when state_root matches.
type SkeletonHydrator struct {
	CallerHome *store.Home
	Now        time.Time
}

func (sh SkeletonHydrator) Hydrate(ctx context.Context, h *store.Home, cfg *ConfigV3) (*Hydration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if skeletonDisabledByEnv() || sh.CallerHome == nil {
		return LedgerHydrator{}.Hydrate(ctx, h, cfg)
	}
	root, listing, cacheable, err := ComputeStateRoot(ctx, h, *cfg)
	if err != nil {
		return nil, err
	}
	if cacheable {
		sv, st := loadAndVerifySkeleton(sh.CallerHome, cfg.EntityID, root, listing, sh.Now)
		if st == SkelValid && sv != nil {
			if err := hydrateConfigFromSkeletonRefs(ctx, h, cfg, sv, listing); err == nil {
				return &Hydration{
					Skeleton:  sv,
					Listing:   listing,
					Root:      root,
					Cacheable: true,
				}, nil
			}
			// ConfigRef pread mismatch or verification failure -> quarantine and cold fallback!
			quarantineSkeletonFile(sv.path)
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
// skeleton under callerHome.CachePath()/world_skel/<eid2>.bin strictly when:
//   - callerHome is writable and MEMLEDGER_NO_SKELETON != 1
//   - ctx.Err() == nil
//   - S1 == S2 (double-sampled state_root before and after scan, closing R8!)
//
// NEVER writes anything into the target/peer home directory (R11).
func PersistWorldSkeleton(
	ctx context.Context,
	callerHome *store.Home,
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
	if skeletonDisabledByEnv() || !cacheable || callerHome == nil || targetHome == nil || base == nil || listing == nil {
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
	keys, ok, err := loadOrCreateSBWSKeys(callerHome, true)
	if err != nil || !ok {
		return nil
	}

	// Map relative path "hex2/name" -> file_idx.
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

	// Build ConfigRefs for reserved entity.* active entries (up to 16).
	var cfgRefs []sbwsConfigRef
	seenCfgIdx := map[uint32]bool{}
	for _, e := range fold.ActiveEntries {
		if e.Erased || e.EffectiveTemporalLaw() != "state" {
			continue
		}
		if isReservedEntitySubjectKey(e.SubjectKey) && e.KeyBy != "" && e.KeyBy != "given" {
			continue
		}
		var field uint32
		switch e.SubjectKey {
		case "entity.name":
			field = sbwsCfgName
		case "entity.lifecycle", "entity.succeeded_by":
			field = sbwsCfgLifecycle
		case "entity.tenant":
			field = sbwsCfgTenant
		case "entity.anchors":
			field = sbwsCfgAnchors
		default:
			continue
		}
		if !isHumanEntityGovernanceProvenance(e.Provenance) {
			continue
		}
		fIdx, ok := entryFileIdx(e)
		if !ok || seenCfgIdx[fIdx] || len(cfgRefs) >= sbws01MaxConfigRefs {
			continue
		}
		ch, ok := getContentHMAC(fIdx)
		if !ok {
			continue
		}
		seenCfgIdx[fIdx] = true
		cfgRefs = append(cfgRefs, sbwsConfigRef{FileIdx: fIdx, Field: field, ContentHMAC: ch})
	}

	// Track which amend entry determined each target's effective key (latest winning amend file_idx).
	amendFileByTarget := map[string]uint32{}
	for _, e := range fold.Canonical {
		if e.Erased || e.Kind != "amend" || e.AmendTarget == "" || strings.TrimSpace(e.AmendKey) == "" {
			continue
		}
		if fIdx, ok := entryFileIdx(e); ok {
			amendFileByTarget[e.AmendTarget] = fIdx
		}
	}

	// Conflict group numbering + counterpart hidden map.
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

	// Reviewed annotation set.
	byID := sf.byID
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
	type pendingRow struct {
		entry EntryV4
		row   sbwsRow
	}
	var pending []pendingRow
	rowIndexByID := map[string]uint32{}
	var warnBits uint32

	for _, e := range fold.Canonical {
		if err := ctx.Err(); err != nil {
			return nil
		}
		if e.Erased || e.Kind == "amend" || e.Kind == "observation" {
			continue
		}
		if !sf.Allows(e) {
			continue
		}
		if len(e.InvisibleTags) > 0 {
			warnBits |= sbwsWarnInvisibleUnicode
		}
		fIdx, ok := entryFileIdx(e)
		if !ok {
			continue
		}
		ch, ok := getContentHMAC(fIdx)
		if !ok {
			continue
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
	rows := make([]sbwsRow, len(pending))
	for i, pr := range pending {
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
		rows[i] = r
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
	}

	bin, err := encodeSkeleton(hdr, cfgRefs, rows, keys)
	if err != nil {
		return nil
	}

	// Atomic write: temp -> Sync -> Rename in callerHome.CachePath()/world_skel/.
	dir := filepath.Join(callerHome.CachePath(), sbws01DirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil
	}
	dst := skeletonFilePath(callerHome, keys, cfg.EntityID)
	tmp, err := os.CreateTemp(dir, ".tmp-sbws-*")
	if err != nil {
		return nil
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(bin); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return nil
	}
	return nil
}

// ProjectFromSkeleton executes the SBWS01 O(k) hot path (§2.5.5):
// selects candidate rows via HMAC (strict superset of matches), preads & verifies
// L1 address + content_hmac, loads any referenced amend files, re-runs AllowsEntry
// and view filters on real EntryV4 records, and reads laws/sessions live.
// Returns (views, loadedEntries, laws, usedHotPath, error).
// When usedHotPath == false (e.g. >2000 candidates, focus view requested, or pread
// integrity failure triggering quarantine), caller falls back to cold LoadLedger.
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
	// Any view requesting focus or sessions+all falls back to cold path (§2.5.5).
	for _, v := range views {
		if v.hasPart(PartFocus) {
			return nil, nil, LawLedger{}, false, nil
		}
	}

	// Compute candidate row superset across all requested views using HMACs & flags.
	candRows := map[int]bool{}
	for _, v := range views {
		wantDue := v.hasPart(PartDue)
		wantCont := v.hasPart(PartContested)
		wantAct := v.hasPart(PartActive)
		wantGrain := v.hasPart(PartGrain)
		if !wantDue && !wantCont && !wantAct && !wantGrain {
			continue
		}
		var wantTopicH [16]byte
		hasTopic := v.Topic != ""
		if hasTopic {
			wantTopicH = sv.keys.topicHMAC(v.Topic)
		}
		var wantPref1H [16]byte
		seg1, canNarrowPref := hasFullFirstSegment(v.SubjectPrefix)
		if canNarrowPref {
			wantPref1H = hmac16(sv.keys.kPrefix1, []byte(seg1))
		}
		for ri, r := range sv.Rows {
			if r.RowFlags&sbwsRowActive == 0 {
				continue
			}
			if hasTopic && r.TopicHMAC != wantTopicH {
				continue
			}
			if canNarrowPref && r.Prefix1HMAC != wantPref1H && r.GivenPrefix1HMAC != wantPref1H {
				continue
			}
			keep := false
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

	// Also include visible shadow heads referenced by candidate due rows.
	extraRows := map[int]bool{}
	for ri := range candRows {
		if sh := sv.Rows[ri].ShadowHeadRow; sh != sbws01NoIdx && int(sh) < len(sv.Rows) {
			extraRows[int(sh)] = true
		}
	}
	for ri := range extraRows {
		candRows[ri] = true
	}

	policy, err := s.PolicyFor(h)
	if err != nil {
		return nil, nil, LawLedger{}, false, err
	}
	vOpts, err := buildVerifyOptsForTarget(h, cfg)
	if err != nil {
		return nil, nil, LawLedger{}, false, err
	}

	// Bounded pread + content_hmac + L1 address verification for candidate entries and amends.
	rowIndices := make([]int, 0, len(candRows))
	for ri := range candRows {
		rowIndices = append(rowIndices, ri)
	}
	slices.Sort(rowIndices)

	loadedEntries := make([]EntryV4, 0, len(rowIndices))
	entryByRow := make(map[int]EntryV4, len(rowIndices))
	entryByID := make(map[string]EntryV4, len(rowIndices))
	amendFiles := map[uint32]bool{}

	for _, ri := range rowIndices {
		if err := ctx.Err(); err != nil {
			return nil, nil, LawLedger{}, false, err
		}
		r := sv.Rows[ri]
		if int(r.FileIdx) >= len(listing.Files) {
			quarantineSkeletonFile(sv.path)
			return nil, nil, LawLedger{}, false, nil
		}
		e, rdErr := verifyAndReadSkeletonEntry(h, cfg, listing.Files[r.FileIdx], r.ContentHMAC, sv.keys, vOpts)
		if rdErr != nil {
			quarantineSkeletonFile(sv.path)
			return nil, nil, LawLedger{}, false, nil
		}
		entryByRow[ri] = e
		entryByID[e.ID] = e
		loadedEntries = append(loadedEntries, e)
		if r.AmendFileIdx != sbws01NoIdx {
			amendFiles[r.AmendFileIdx] = true
		}
	}

	// Read referenced amend files so EffectiveSubjectKey matches real amend state.
	var amendEntries []EntryV4
	for fIdx := range amendFiles {
		if int(fIdx) >= len(listing.Files) {
			quarantineSkeletonFile(sv.path)
			return nil, nil, LawLedger{}, false, nil
		}
		raw, rErr := store.ReadRegularBounded(h.Root(), path.Join("entries", listing.Files[fIdx]), maxEntryBytes)
		if rErr != nil {
			quarantineSkeletonFile(sv.path)
			return nil, nil, LawLedger{}, false, nil
		}
		ae, pErr := ParseEntryV4(raw, vOpts)
		if pErr != nil {
			quarantineSkeletonFile(sv.path)
			return nil, nil, LawLedger{}, false, nil
		}
		amendEntries = append(amendEntries, ae)
	}
	hasCtrl := len(cfg.ActiveControllers()) > 0
	amend := ApplyAmendmentsWithGovernance(amendEntries, hasCtrl)

	// Read laws live (never cached in skeleton).
	laws, lErr := ReadLawsTolerant(h, cfg)
	if lErr != nil && laws.Head == "" {
		return nil, nil, LawLedger{}, false, lErr
	}

	// Total active/folded counts across all rows (for unfiltered views).
	totalSkelActive := 0
	totalSkelFolded := 0
	for _, r := range sv.Rows {
		if r.RowFlags&sbwsRowActive != 0 {
			totalSkelActive++
		} else if r.RowFlags&sbwsRowSuperseded != 0 {
			totalSkelFolded++
		}
	}

	asOfNow := asOf.Instant
	if asOf.Zone != nil {
		asOfNow = asOfNow.In(asOf.Zone)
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
			Name:        v.Name,
			Omitted:     omitted,
			TotalActive: totalSkelActive,
			TotalFolded: totalSkelFolded,
		}
		hasViewFilter := v.Topic != "" || v.Subject != "" || v.SubjectPrefix != "" ||
			v.Layer != "" || v.Scope != "" || v.Model != "" || v.Role != ""
		if hasViewFilter {
			cnt := 0
			for _, ri := range rowIndices {
				if entryMatchesView(entryByRow[ri]) {
					cnt++
				}
			}
			res.TotalActive = cnt
		}

		// Due reviews calibrated against fixed asOf.
		if want[PartDue] {
			win, wErr := newDueReviewWindowInZone(v.DueWithin, v.DueBefore, asOfNow, asOf.Zone)
			if wErr == nil {
				for _, ri := range rowIndices {
					r := sv.Rows[ri]
					if r.RowFlags&sbwsRowHasReviewAt == 0 || r.RowFlags&sbwsRowReviewed != 0 || r.RowFlags&sbwsRowStrictDismissed != 0 {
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
					res.DueReviews = append(res.DueReviews, DueReview{
						ID:         e.ID,
						Kind:       e.Kind,
						Topic:      e.Topic,
						SubjectKey: EffectiveSubjectKey(e, amend),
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

		// Contested groups.
		if want[PartContested] {
			byGrp := map[uint32][]int{}
			for _, ri := range rowIndices {
				r := sv.Rows[ri]
				if r.RowFlags&sbwsRowContested == 0 || r.ConflictGroup == 0 {
					continue
				}
				if entryMatchesView(entryByRow[ri]) {
					byGrp[r.ConflictGroup] = append(byGrp[r.ConflictGroup], ri)
				}
			}
			for _, rList := range byGrp {
				ids := make([]string, 0, len(rList))
				cHidden := false
				for _, ri := range rList {
					ids = append(ids, entryByRow[ri].ID)
					if sv.Rows[ri].RowFlags&sbwsRowCounterpartHidden != 0 {
						cHidden = true
					}
				}
				ea := entryByRow[rList[0]]
				var eb EntryV4
				if len(rList) > 1 {
					eb = entryByRow[rList[1]]
				}
				subj := EffectiveSubjectKey(ea, amend)
				if subj == "" {
					subj = EffectiveSubjectKey(eb, amend)
				}
				titleA, _ := NormalizeInvisibleUnicode(policy.Redact(ea.Title).Text)
				titleB, _ := NormalizeInvisibleUnicode(policy.Redact(eb.Title).Text)
				res.Contested = append(res.Contested, WorldConflict{
					EntryA:            ea.ID,
					TitleA:            titleA,
					EntryB:            eb.ID,
					TitleB:            titleB,
					Entries:           ids,
					Topic:             ea.Topic,
					Subject:           subj,
					CounterpartHidden: cHidden,
				})
			}
			slices.SortFunc(res.Contested, func(a, b WorldConflict) int {
				if n := strings.Compare(a.Topic, b.Topic); n != 0 {
					return n
				}
				return strings.Compare(a.EntryA, b.EntryA)
			})
		}

		// Contested laws & standing laws (live).
		if want[PartContestedLaws] || want[PartContested] {
			if v.SubjectPrefix == "" && v.Subject == "" && v.Layer != "grain" && v.Model == "" && v.Role == "" &&
				(scope == nil || len(scope.AllowSubjectPrefixes) == 0) {
				for _, lid := range sortedMapKeys(laws.Laws) {
					el := laws.Laws[lid]
					if el.Status != "contested" {
						continue
					}
					lawScope := "core"
					if len(el.Variants) > 0 && el.Variants[0].Scope != "" {
						lawScope = el.Variants[0].Scope
					}
					if scope != nil && !scope.AllowsLawScope(lawScope) {
						continue
					}
					if v.Topic != "" && lawScope != "core" && lawScope != v.Topic {
						continue
					}
					redTexts := make([]string, len(el.Texts))
					for i, t := range el.Texts {
						redTexts[i], _ = NormalizeInvisibleUnicode(policy.Redact(t).Text)
					}
					res.ContestedLaws = append(res.ContestedLaws, ContestedLawAlert{
						LawID: lid, Variants: len(el.Texts), ExpectRev: el.ExpectRev, Texts: redTexts,
					})
				}
			}
		}
		if want[PartLaws] {
			lawsByScope := map[string][]StandingLaw{}
			for _, r := range laws.Rules {
				sc := r.Scope
				if sc == "" {
					sc = "core"
				}
				if scope != nil && !scope.AllowsLawScope(sc) {
					continue
				}
				if v.Topic != "" && sc != "core" && sc != v.Topic {
					continue
				}
				red := r
				red.Scope = sc
				red.Text, _ = NormalizeInvisibleUnicode(policy.Redact(r.Text).Text)
				lawsByScope[sc] = append(lawsByScope[sc], red)
			}
			if len(lawsByScope) > 0 {
				res.LawsByScope = lawsByScope
			}
		}

		// Active topics & grain.
		if want[PartActive] || want[PartGrain] {
			byTopic := map[string][]WorldClaim{}
			var grainRaw []EntryV4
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
				if law == "grain" {
					if want[PartGrain] {
						grainRaw = append(grainRaw, e)
					}
					continue
				}
				if !want[PartActive] {
					continue
				}
				title, _ := NormalizeInvisibleUnicode(policy.Redact(e.Title).Text)
				summary, _ := NormalizeInvisibleUnicode(policy.Redact(firstSummaryLine(e.Body)).Text)
				claim := WorldClaim{
					ID:          e.ID,
					Kind:        e.Kind,
					TemporalLaw: law,
					Topic:       e.Topic,
					SubjectKey:  EffectiveSubjectKey(e, amend),
					Title:       title,
					Summary:     summary,
					SourceType:  e.SourceType,
					Provenance:  e.Provenance,
					EventTime:   e.EventTime.Time,
					RecordedAt:  e.RecordedAt,
					ReviewAt:    e.ReviewAt,
					ActorRole:   e.ActorRole,
					Model:       e.Model,
					Harness:     e.Harness,
					Scope:       e.Scope,
					Concepts:    e.Concepts,
					Revisions:   1,
					Contested:   r.RowFlags&sbwsRowContested != 0,
				}
				t := e.Topic
				if t == "" {
					t = "unsorted"
				}
				byTopic[t] = append(byTopic[t], claim)
			}
			if want[PartActive] {
				topics := make([]WorldTopicState, 0, len(byTopic))
				for t, claims := range byTopic {
					slices.SortFunc(claims, func(a, b WorldClaim) int {
						ra, rb := worldKindRank(a.Kind), worldKindRank(b.Kind)
						if ra != rb {
							return ra - rb
						}
						return CompareEntries(entryByID[a.ID], entryByID[b.ID], "event")
					})
					topics = append(topics, WorldTopicState{Topic: t, Claims: claims, TotalCount: len(claims)})
				}
				slices.SortFunc(topics, func(a, b WorldTopicState) int {
					if a.TotalCount != b.TotalCount {
						return b.TotalCount - a.TotalCount
					}
					return strings.Compare(a.Topic, b.Topic)
				})
				res.Topics = topics
			}
			if want[PartGrain] && len(grainRaw) > 0 {
				slices.SortFunc(grainRaw, func(a, b EntryV4) int {
					aEthos, bEthos := a.Kind == "ethos", b.Kind == "ethos"
					if aEthos != bEthos {
						if aEthos {
							return -1
						}
						return 1
					}
					return fastCompareEntriesEvent(a, b)
				})
				lim := len(grainRaw)
				if v.Limit > 0 && lim > v.Limit {
					lim = v.Limit
					res.Truncated = true
				} else if lim > MaxWorldViewLimit {
					lim = MaxWorldViewLimit
					res.Truncated = true
				}
				for i := 0; i < lim; i++ {
					e := grainRaw[i]
					title, _ := NormalizeInvisibleUnicode(policy.Redact(e.Title).Text)
					summary, _ := NormalizeInvisibleUnicode(policy.Redact(firstSummaryLine(e.Body)).Text)
					res.Grain = append(res.Grain, WorldClaim{
						ID: e.ID, Kind: e.Kind, TemporalLaw: "grain", Topic: e.Topic,
						SubjectKey: EffectiveSubjectKey(e, amend), Title: title, Summary: summary,
						SourceType: e.SourceType, Provenance: e.Provenance, EventTime: e.EventTime.Time,
						RecordedAt: e.RecordedAt, ReviewAt: e.ReviewAt, Scope: e.Scope, Revisions: 1,
					})
				}
			}
		}

		// Live sessions if requested and allowed.
		if want[PartSessions] && (scope == nil || scope.SessionsAllowed()) {
			if ov, all := ListSessionsCached(h, cfg, nil, policy, 5, false); len(all) > 0 {
				res.Focus = &WorldFocus{RecentSessions: ov.Recent}
			}
		}

		if v.Limit > 0 {
			if len(res.DueReviews) > v.Limit {
				res.DueReviews = res.DueReviews[:v.Limit]
				res.Truncated = true
			}
			if len(res.Contested) > v.Limit {
				res.Contested = res.Contested[:v.Limit]
				res.Truncated = true
			}
			if len(res.Topics) > 0 {
				rem := v.Limit
				var capped []WorldTopicState
				for _, ts := range res.Topics {
					if rem <= 0 {
						res.Truncated = true
						break
					}
					if len(ts.Claims) > rem {
						ts.Claims = ts.Claims[:rem]
						res.Truncated = true
					}
					rem -= len(ts.Claims)
					capped = append(capped, ts)
				}
				res.Topics = capped
			}
		}
		results = append(results, res)
	}

	var _ redact.Policy = policy
	return results, loadedEntries, laws, true, nil
}
