package bio

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	worldIndexBinFileName      = "world_index.bin"
	sessionPostingsBinFileName = "session_postings.bin"

	worldIndexBinMagic      = "SBWI08\x00\x01"
	sessionPostingsBinMagic = "SBSP03\x00\x01"
	binChecksumBytes        = sha256.Size
)

func appendBinChecksum(buf []byte) []byte {
	sum := sha256.Sum256(buf)
	return append(buf, sum[:]...)
}

func verifyAndStripBinChecksum(raw []byte) ([]byte, error) {
	if len(raw) < binChecksumBytes {
		return nil, errors.New("binary cache truncated (missing checksum)")
	}
	payload := raw[:len(raw)-binChecksumBytes]
	got := raw[len(raw)-binChecksumBytes:]
	want := sha256.Sum256(payload)
	if !bytes.Equal(got, want[:]) {
		return nil, errors.New("binary cache checksum mismatch")
	}
	return payload, nil
}

// --- Minimal bounds-checked pure-Go binary helpers ---

type binWriter struct {
	buf []byte
}

func (w *binWriter) putUvarint(v uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	w.buf = append(w.buf, tmp[:n]...)
}

func (w *binWriter) putString(s string) {
	w.putUvarint(uint64(len(s)))
	w.buf = append(w.buf, s...)
}

func (w *binWriter) putUint64LE(v uint64) {
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	w.buf = append(w.buf, tmp[:]...)
}

func (w *binWriter) putUint32LE(v uint32) {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	w.buf = append(w.buf, tmp[:]...)
}

type binReader struct {
	data []byte
	pos  int
}

func (r *binReader) uvarint() (uint64, error) {
	if r.pos >= len(r.data) {
		return 0, errors.New("unexpected EOF")
	}
	v, n := binary.Uvarint(r.data[r.pos:])
	if n <= 0 {
		return 0, errors.New("invalid varint")
	}
	r.pos += n
	return v, nil
}

func (r *binReader) str() (string, error) {
	n, err := r.uvarint()
	if err != nil {
		return "", err
	}
	if n > uint64(len(r.data)-r.pos) {
		return "", errors.New("string exceeds buffer")
	}
	s := string(r.data[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

func (r *binReader) uint64LE() (uint64, error) {
	if len(r.data)-r.pos < 8 {
		return 0, errors.New("unexpected EOF")
	}
	v := binary.LittleEndian.Uint64(r.data[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

// --- WorldIndex binary sidecar (local/world_index.bin) ---

func encodeWorldIndexBin(idx WorldIndex, jsonSize, jsonMtimeNano int64) []byte {
	var w binWriter
	w.buf = make([]byte, 0, len(idx.Nodes)*32+len(idx.Anchors)*24+1024)
	w.buf = append(w.buf, worldIndexBinMagic...)
	w.putUint64LE(uint64(jsonSize))
	w.putUint64LE(uint64(jsonMtimeNano))

	w.putString(idx.IndexVersion)
	w.putString(idx.EntityID)
	w.putString(idx.LedgerHead)
	w.putString(idx.LawsHead)
	w.putString(idx.SessionsDigest)
	w.putString(idx.BuiltAt)
	w.putString(idx.GovDigest)
	w.putString(idx.ConceptDigest)

	st := idx.Stats
	for _, v := range []int{
		st.TotalAnchors, st.PathAnchors, st.ErrorAnchors, st.SymbolAnchors,
		st.TermAnchors, st.TopicAnchors, st.TagAnchors, st.SubjectAnchors,
		st.IndexedEntries, st.IndexedLaws, st.IndexedSessions, st.IndexedTurns,
		st.GraphNodes, st.GraphEdges,
	} {
		if v < 0 {
			v = 0
		}
		w.putUvarint(uint64(v))
	}

	w.putUvarint(uint64(len(idx.Nodes)))
	for _, n := range idx.Nodes {
		flags := n.Kind & 0x7f
		if n.Superseded {
			flags |= 0x80
		}
		w.buf = append(w.buf, flags)
		w.putString(n.Ref)
	}

	w.putUvarint(uint64(len(idx.Anchors)))
	for _, a := range idx.Anchors {
		w.putString(a)
	}

	// Delta-varint encode sorted AnchorNodes; NodeAnchors is reconstructed in O(E) on load.
	for _, list := range idx.AnchorNodes {
		w.putUvarint(uint64(len(list)))
		var prev int32
		for i, nid := range list {
			var delta uint64
			if i == 0 {
				delta = uint64(nid)
			} else {
				delta = uint64(nid - prev)
			}
			w.putUvarint(delta)
			prev = nid
		}
	}
	return appendBinChecksum(w.buf)
}

func decodeWorldIndexBin(data []byte, expectJSONSize, expectJSONMtime int64, checkJSONMeta bool) (WorldIndex, error) {
	payload, err := verifyAndStripBinChecksum(data)
	if err != nil {
		return WorldIndex{}, err
	}
	data = payload
	if len(data) < len(worldIndexBinMagic)+16 || string(data[:len(worldIndexBinMagic)]) != worldIndexBinMagic {
		return WorldIndex{}, errors.New("bad world_index.bin magic")
	}
	r := binReader{data: data, pos: len(worldIndexBinMagic)}
	jSize, err := r.uint64LE()
	if err != nil {
		return WorldIndex{}, err
	}
	jMtime, err := r.uint64LE()
	if err != nil {
		return WorldIndex{}, err
	}
	if checkJSONMeta && (int64(jSize) != expectJSONSize || int64(jMtime) != expectJSONMtime) {
		return WorldIndex{}, errors.New("world_index.bin out of sync with world_index.json")
	}

	var idx WorldIndex
	if idx.IndexVersion, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.EntityID, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.LedgerHead, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.LawsHead, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.SessionsDigest, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.BuiltAt, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.GovDigest, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.ConceptDigest, err = r.str(); err != nil {
		return WorldIndex{}, err
	}

	var sv [14]int
	for i := range sv {
		v, err := r.uvarint()
		if err != nil {
			return WorldIndex{}, err
		}
		sv[i] = int(v)
	}
	idx.Stats = WorldIndexStats{
		TotalAnchors: sv[0], PathAnchors: sv[1], ErrorAnchors: sv[2], SymbolAnchors: sv[3],
		TermAnchors: sv[4], TopicAnchors: sv[5], TagAnchors: sv[6], SubjectAnchors: sv[7],
		IndexedEntries: sv[8], IndexedLaws: sv[9], IndexedSessions: sv[10], IndexedTurns: sv[11],
		GraphNodes: sv[12], GraphEdges: sv[13],
	}

	numNodes, err := r.uvarint()
	// Each node requires >= 2 bytes (1B flags + 1B varint string len).
	if err != nil || numNodes > 5_000_000 || numNodes*2 > uint64(len(r.data)-r.pos) {
		return WorldIndex{}, errors.New("invalid node count")
	}
	idx.Nodes = make([]IndexedNode, int(numNodes))
	for i := range idx.Nodes {
		if r.pos >= len(r.data) {
			return WorldIndex{}, errors.New("unexpected EOF in nodes")
		}
		flags := r.data[r.pos]
		r.pos++
		ref, err := r.str()
		if err != nil {
			return WorldIndex{}, err
		}
		idx.Nodes[i] = IndexedNode{
			Kind:       flags & 0x7f,
			Ref:        ref,
			Superseded: (flags & 0x80) != 0,
		}
	}

	numAnchors, err := r.uvarint()
	// Each anchor requires >= 1B string length + >= 1B AnchorNodes count varint.
	if err != nil || numAnchors > 5_000_000 || numAnchors*2 > uint64(len(r.data)-r.pos) {
		return WorldIndex{}, errors.New("invalid anchor count")
	}
	idx.Anchors = make([]string, int(numAnchors))
	for i := range idx.Anchors {
		s, err := r.str()
		if err != nil {
			return WorldIndex{}, err
		}
		idx.Anchors[i] = s
	}

	idx.AnchorNodes = make([][]int32, int(numAnchors))
	nodeDeg := make([]int32, int(numNodes))
	totalEdges := 0
	for aid := 0; aid < int(numAnchors); aid++ {
		cnt, err := r.uvarint()
		// Each posting delta varint consumes >= 1 byte.
		if err != nil || cnt > numNodes || cnt > uint64(len(r.data)-r.pos) {
			return WorldIndex{}, errors.New("invalid anchor_nodes count")
		}
		if cnt == 0 {
			continue
		}
		list := make([]int32, int(cnt))
		var cur int32
		for j := 0; j < int(cnt); j++ {
			delta, err := r.uvarint()
			if err != nil {
				return WorldIndex{}, err
			}
			var next uint64
			if j == 0 {
				next = delta
			} else {
				if delta == 0 {
					return WorldIndex{}, errors.New("non-increasing node id delta")
				}
				if delta > math.MaxUint64-uint64(cur) {
					return WorldIndex{}, errors.New("node id delta overflow")
				}
				next = uint64(cur) + delta
			}
			if next >= numNodes || next > math.MaxInt32 {
				return WorldIndex{}, errors.New("node id out of bounds")
			}
			cur = int32(next)
			list[j] = cur
			nodeDeg[cur]++
		}
		idx.AnchorNodes[aid] = list
		totalEdges += int(cnt)
	}

	// Reconstruct NodeAnchors in a single cache-friendly flat-backed pass.
	idx.NodeAnchors = make([][]int32, int(numNodes))
	backing := make([]int32, totalEdges)
	off := 0
	for nid, d := range nodeDeg {
		if d > 0 {
			idx.NodeAnchors[nid] = backing[off : off : off+int(d)]
			off += int(d)
		}
	}
	for aid, list := range idx.AnchorNodes {
		a32 := int32(aid)
		for _, nid := range list {
			idx.NodeAnchors[nid] = append(idx.NodeAnchors[nid], a32)
		}
	}
	if !idx.ValidStructure() {
		return WorldIndex{}, errors.New("invalid reconstructed world index")
	}
	return idx, nil
}

func decodeWorldIndexBinHeaderPrefix(data []byte, expectJSONSize, expectJSONMtime int64, checkJSONMeta bool) (WorldIndex, error) {
	if len(data) < len(worldIndexBinMagic)+16 || string(data[:len(worldIndexBinMagic)]) != worldIndexBinMagic {
		return WorldIndex{}, errors.New("bad world_index.bin magic")
	}
	r := binReader{data: data, pos: len(worldIndexBinMagic)}
	jSize, err := r.uint64LE()
	if err != nil {
		return WorldIndex{}, err
	}
	jMtime, err := r.uint64LE()
	if err != nil {
		return WorldIndex{}, err
	}
	if checkJSONMeta && (int64(jSize) != expectJSONSize || int64(jMtime) != expectJSONMtime) {
		return WorldIndex{}, errors.New("world_index.bin out of sync with world_index.json")
	}
	var idx WorldIndex
	if idx.IndexVersion, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.EntityID, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.LedgerHead, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.LawsHead, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.SessionsDigest, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.BuiltAt, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.GovDigest, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	if idx.ConceptDigest, err = r.str(); err != nil {
		return WorldIndex{}, err
	}
	var sv [14]int
	for i := range sv {
		v, err := r.uvarint()
		if err != nil {
			return WorldIndex{}, err
		}
		sv[i] = int(v)
	}
	idx.Stats = WorldIndexStats{
		TotalAnchors: sv[0], PathAnchors: sv[1], ErrorAnchors: sv[2], SymbolAnchors: sv[3],
		TermAnchors: sv[4], TopicAnchors: sv[5], TagAnchors: sv[6], SubjectAnchors: sv[7],
		IndexedEntries: sv[8], IndexedLaws: sv[9], IndexedSessions: sv[10], IndexedTurns: sv[11],
		GraphNodes: sv[12], GraphEdges: sv[13],
	}
	return idx, nil
}

func readCachedWorldIndexBinHeader(root *os.Root) (WorldIndex, error) {
	checkJSON := false
	var jSize, jMtime int64
	if jInfo, err := root.Lstat(worldIndexFileName); err == nil && jInfo.Mode().IsRegular() {
		checkJSON = true
		jSize = jInfo.Size()
		jMtime = jInfo.ModTime().UnixNano()
	}
	f, err := root.Open(worldIndexBinFileName)
	if err != nil {
		return WorldIndex{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < int64(len(worldIndexBinMagic)+16+binChecksumBytes) || st.Size() > maxWorldIndexBytes {
		return WorldIndex{}, errors.New("world_index.bin invalid or truncated")
	}
	bodyLen := st.Size() - binChecksumBytes
	hdrLen := min(int64(4096), bodyLen)
	hdrBuf := make([]byte, hdrLen)
	if _, err := io.ReadFull(f, hdrBuf); err != nil {
		return WorldIndex{}, err
	}
	idx, err := decodeWorldIndexBinHeaderPrefix(hdrBuf, jSize, jMtime, checkJSON)
	if err != nil {
		return WorldIndex{}, err
	}
	// I1: Verify full SBWI05 SHA-256 tail checksum without deserializing full graph arrays
	// so a valid header with a corrupted body/tail can never report stale=false.
	h := sha256.New()
	_, _ = h.Write(hdrBuf)
	if rem := bodyLen - hdrLen; rem > 0 {
		if _, err := io.CopyN(h, f, rem); err != nil {
			return WorldIndex{}, errors.New("world_index.bin truncated body")
		}
	}
	var wantSum [binChecksumBytes]byte
	if _, err := io.ReadFull(f, wantSum[:]); err != nil {
		return WorldIndex{}, errors.New("world_index.bin truncated checksum")
	}
	if !bytes.Equal(h.Sum(nil), wantSum[:]) {
		return WorldIndex{}, errors.New("world_index.bin checksum mismatch")
	}
	return idx, nil
}

func readCachedWorldIndexBin(root *os.Root) (WorldIndex, error) {
	checkJSON := false
	var jSize, jMtime int64
	if jInfo, err := root.Lstat(worldIndexFileName); err == nil && jInfo.Mode().IsRegular() {
		checkJSON = true
		jSize = jInfo.Size()
		jMtime = jInfo.ModTime().UnixNano()
	}
	raw, err := store.ReadRegularBounded(root, worldIndexBinFileName, maxWorldIndexBytes)
	if err != nil {
		return WorldIndex{}, err
	}
	return decodeWorldIndexBin(raw, jSize, jMtime, checkJSON)
}

// peekCachedWorldIndexBinHeader reads ONLY the <=4 KiB header prefix of world_index.bin
// (zero 15 MiB payload read) so callers can reject mismatched LedgerHead / SessionsDigest /
// GovDigest before reading or decoding the full binary graph.
func peekCachedWorldIndexBinHeader(h *store.Home) (WorldIndex, bool) {
	if h == nil || h.CachePath() == "" {
		return WorldIndex{}, false
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return WorldIndex{}, false
	}
	defer root.Close()
	checkJSON := false
	var jSize, jMtime int64
	if jInfo, err := root.Lstat(worldIndexFileName); err == nil && jInfo.Mode().IsRegular() {
		checkJSON = true
		jSize = jInfo.Size()
		jMtime = jInfo.ModTime().UnixNano()
	}
	f, err := root.Open(worldIndexBinFileName)
	if err != nil {
		return WorldIndex{}, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < int64(len(worldIndexBinMagic)+16+binChecksumBytes) || st.Size() > maxWorldIndexBytes {
		return WorldIndex{}, false
	}
	bodyLen := st.Size() - binChecksumBytes
	hdrLen := min(int64(4096), bodyLen)
	hdrBuf := make([]byte, hdrLen)
	if _, err := io.ReadFull(f, hdrBuf); err != nil {
		return WorldIndex{}, false
	}
	idx, err := decodeWorldIndexBinHeaderPrefix(hdrBuf, jSize, jMtime, checkJSON)
	if err != nil {
		return WorldIndex{}, false
	}
	return idx, true
}

func writeCachedWorldIndexBinWithWriter(cachePath string, idx WorldIndex, writeFn func(string, []byte) error) error {
	var jSize, jMtime int64
	if jInfo, err := os.Lstat(filepath.Join(cachePath, worldIndexFileName)); err == nil && jInfo.Mode().IsRegular() {
		jSize = jInfo.Size()
		jMtime = jInfo.ModTime().UnixNano()
	}
	bin := encodeWorldIndexBin(idx, jSize, jMtime)
	if len(bin) > maxWorldIndexBytes {
		return fail("E_BUDGET", "world_index.bin exceeds 128 MiB limit")
	}
	return writeFn(worldIndexBinFileName, bin)
}

// --- Session Postings direct-lookup binary sidecar (local/session_postings.bin) ---
// Layout:
//   [0..8)   magic "SBSP01\x00\x01"
//   uint32   entityIDLen + entityID bytes
//   uint32   digestLen   + sessionsDigest bytes
//   uint32   numTokens
//   uint32   tokPoolLen
//   table:   numTokens * 16 bytes: (tokOff uint32, tokLen uint32, postOff uint32, postCount uint32)
//   tokPool: concatenated sorted UTF-8 token strings
//   postPool: delta-varint encoded sorted session indices for each token

func encodeSessionPostingsBin(cat *SessionCatalog) []byte {
	if cat == nil {
		return nil
	}
	numTok := len(cat.Tokens)
	tokPoolLen := 0
	for _, t := range cat.Tokens {
		tokPoolLen += len(t)
	}
	var postPool bytes.Buffer
	postPool.Grow(numTok * 6)
	table := make([]byte, numTok*16)
	var tokPool bytes.Buffer
	tokPool.Grow(tokPoolLen)

	var vbuf [binary.MaxVarintLen64]byte
	for i, tok := range cat.Tokens {
		tokOff := uint32(tokPool.Len())
		tokLen := uint32(len(tok))
		tokPool.WriteString(tok)

		postOff := uint32(postPool.Len())
		plist := cat.Postings[i]
		postCnt := uint32(len(plist))
		var prev int32
		for j, sid := range plist {
			var delta uint64
			if j == 0 {
				delta = uint64(sid)
			} else {
				delta = uint64(sid - prev)
			}
			n := binary.PutUvarint(vbuf[:], delta)
			postPool.Write(vbuf[:n])
			prev = sid
		}
		base := i * 16
		binary.LittleEndian.PutUint32(table[base+0:], tokOff)
		binary.LittleEndian.PutUint32(table[base+4:], tokLen)
		binary.LittleEndian.PutUint32(table[base+8:], postOff)
		binary.LittleEndian.PutUint32(table[base+12:], postCnt)
	}

	var w binWriter
	w.buf = make([]byte, 0, 40+len(cat.EntityID)+len(cat.SessionsDigest)+len(cat.GovDigest)+len(table)+tokPool.Len()+postPool.Len())
	w.buf = append(w.buf, sessionPostingsBinMagic...)
	w.putUint32LE(uint32(len(cat.EntityID)))
	w.buf = append(w.buf, cat.EntityID...)
	w.putUint32LE(uint32(len(cat.SessionsDigest)))
	w.buf = append(w.buf, cat.SessionsDigest...)
	w.putUint32LE(uint32(len(cat.GovDigest)))
	w.buf = append(w.buf, cat.GovDigest...)
	w.putUint32LE(uint32(numTok))
	w.putUint32LE(uint32(tokPool.Len()))
	w.buf = append(w.buf, table...)
	w.buf = append(w.buf, tokPool.Bytes()...)
	w.buf = append(w.buf, postPool.Bytes()...)
	return appendBinChecksum(w.buf)
}

type binaryPostingsView struct {
	entityID       string
	sessionsDigest string
	govDigest      string
	numTokens      int
	table          []byte
	tokPool        []byte
	postPool       []byte
}

func openBinaryPostingsView(raw []byte) (*binaryPostingsView, error) {
	payload, err := verifyAndStripBinChecksum(raw)
	if err != nil {
		return nil, err
	}
	raw = payload
	if len(raw) < len(sessionPostingsBinMagic)+16 || string(raw[:len(sessionPostingsBinMagic)]) != sessionPostingsBinMagic {
		return nil, errors.New("bad session_postings.bin magic")
	}
	pos := len(sessionPostingsBinMagic)
	readU32 := func() (uint32, error) {
		if len(raw)-pos < 4 {
			return 0, errors.New("truncated u32")
		}
		v := binary.LittleEndian.Uint32(raw[pos : pos+4])
		pos += 4
		return v, nil
	}
	eidLen, err := readU32()
	if err != nil || uint64(eidLen) > uint64(len(raw)-pos) {
		return nil, errors.New("truncated entity_id")
	}
	eid := string(raw[pos : pos+int(eidLen)])
	pos += int(eidLen)

	digLen, err := readU32()
	if err != nil || uint64(digLen) > uint64(len(raw)-pos) {
		return nil, errors.New("truncated digest")
	}
	dig := string(raw[pos : pos+int(digLen)])
	pos += int(digLen)

	govLen, err := readU32()
	if err != nil || uint64(govLen) > uint64(len(raw)-pos) {
		return nil, errors.New("truncated gov_digest")
	}
	govDig := string(raw[pos : pos+int(govLen)])
	pos += int(govLen)

	numTok, err := readU32()
	if err != nil {
		return nil, err
	}
	tokPoolLen, err := readU32()
	if err != nil {
		return nil, err
	}
	tableBytes := uint64(numTok) * 16
	if tableBytes+uint64(tokPoolLen) > uint64(len(raw)-pos) {
		return nil, errors.New("truncated postings body")
	}
	table := raw[pos : pos+int(tableBytes)]
	pos += int(tableBytes)
	tokPool := raw[pos : pos+int(tokPoolLen)]
	pos += int(tokPoolLen)
	postPool := raw[pos:]
	return &binaryPostingsView{
		entityID:       eid,
		sessionsDigest: dig,
		govDigest:      govDig,
		numTokens:      int(numTok),
		table:          table,
		tokPool:        tokPool,
		postPool:       postPool,
	}, nil
}

func (v *binaryPostingsView) tokenBytes(i int) []byte {
	base := i * 16
	off := binary.LittleEndian.Uint32(v.table[base+0:])
	ln := binary.LittleEndian.Uint32(v.table[base+4:])
	if uint64(off)+uint64(ln) > uint64(len(v.tokPool)) {
		return nil
	}
	return v.tokPool[off : off+ln]
}

func (v *binaryPostingsView) decodePosting(i int, maxSess int) []int32 {
	base := i * 16
	if i < 0 || base+16 > len(v.table) {
		return nil
	}
	off := int(binary.LittleEndian.Uint32(v.table[base+8:]))
	cnt := int(binary.LittleEndian.Uint32(v.table[base+12:]))
	if cnt <= 0 || off < 0 || off >= len(v.postPool) || maxSess <= 0 {
		return nil
	}
	// Hard cap against corrupted cnt causing multi-GiB OOM allocations.
	maxPossible := min(maxSess, len(v.postPool)-off)
	if cnt > maxPossible {
		return nil
	}
	out := make([]int32, 0, cnt)
	pos := off
	var cur int32
	for j := 0; j < cnt; j++ {
		if pos >= len(v.postPool) {
			return nil
		}
		delta, n := binary.Uvarint(v.postPool[pos:])
		if n <= 0 {
			return nil
		}
		pos += n
		var next uint64
		if j == 0 {
			next = delta
		} else {
			if delta == 0 || delta > math.MaxUint64-uint64(cur) {
				return nil
			}
			next = uint64(cur) + delta
		}
		if next >= uint64(maxSess) || next > math.MaxInt32 {
			return nil
		}
		cur = int32(next)
		out = append(out, cur)
	}
	return out
}

func (v *binaryPostingsView) lookupExact(tok string, maxSess int) ([]int32, bool) {
	tb := []byte(tok)
	lo, hi := 0, v.numTokens
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		cmp := bytes.Compare(v.tokenBytes(mid), tb)
		if cmp < 0 {
			lo = mid + 1
		} else if cmp > 0 {
			hi = mid
		} else {
			return v.decodePosting(mid, maxSess), true
		}
	}
	return nil, false
}

func (v *binaryPostingsView) candidateSessions(
	sessions []SessionCatalogEntry,
	q SearchQuery,
	opts SessionSearchOptions,
	since, until time.Time,
	anchorTime *time.Time,
	maxCandidates int,
) ([]SessionCatalogEntry, int) {
	if v == nil || len(sessions) == 0 || len(q.Clauses) == 0 {
		return nil, 0
	}
	if maxCandidates <= 0 {
		maxCandidates = 48
	}
	if opts.SessionID != "" {
		for _, se := range sessions {
			if se.SessionID == opts.SessionID {
				if se.TurnCount > 0 {
					return []SessionCatalogEntry{se}, 1
				}
				return nil, 0
			}
		}
		return nil, 0
	}

	queryToks := make([]string, 0, len(q.AllTokens))
	seenTok := map[string]bool{}
	for _, tok := range q.AllTokens {
		if !shouldIndexCatalogToken(tok) {
			continue
		}
		if !seenTok[tok] {
			seenTok[tok] = true
			queryToks = append(queryToks, tok)
		}
	}
	if len(queryToks) == 0 {
		queryToks = slices.Clone(q.AllTokens)
	}

	nSessions := float64(len(sessions))
	scores := map[int32]float64{}
	tokHits := map[int32]int{}

	for _, tok := range queryToks {
		matchedExact := 0
		if posting, ok := v.lookupExact(tok, len(sessions)); ok {
			matchedExact = len(posting)
			idf := math.Log(1.0 + (nSessions-float64(len(posting))+0.5)/(float64(len(posting))+0.5))
			if idf < 0.1 {
				idf = 0.1
			}
			for _, sid := range posting {
				scores[sid] += idf
				tokHits[sid]++
			}
		}
		if matchedExact < maxCandidates && !containsUnspacedOrHangul(tok) && countBaseClusters(tok) >= 3 && v.numTokens <= 100000 {
			tb := []byte(tok)
			for ti := 0; ti < v.numTokens; ti++ {
				ct := v.tokenBytes(ti)
				if len(ct) > len(tb) && bytes.Contains(ct, tb) {
					posting := v.decodePosting(ti, len(sessions))
					idf := 0.5 * math.Log(1.0+(nSessions-float64(len(posting))+0.5)/(float64(len(posting))+0.5))
					if idf < 0.05 {
						idf = 0.05
					}
					for _, sid := range posting {
						scores[sid] += idf
					}
				}
			}
		}
	}
	if len(scores) == 0 {
		return nil, 0
	}

	type scoredSess struct {
		idx   int32
		score float64
		hits  int
		last  string
	}
	ranked := make([]scoredSess, 0, len(scores))
	for sid, sc := range scores {
		se := sessions[sid]
		if se.TurnCount == 0 {
			continue
		}
		if !catalogEntryMatchesFilters(se, opts) {
			continue
		}
		if !since.IsZero() && se.LastTS != "" {
			if lt, err := time.Parse(time.RFC3339Nano, se.LastTS); err == nil && lt.Before(since) {
				continue
			}
		}
		if !until.IsZero() && se.FirstTS != "" {
			if ft, err := time.Parse(time.RFC3339Nano, se.FirstTS); err == nil && ft.After(until) {
				continue
			}
		}
		if anchorTime != nil && !anchorTime.IsZero() && se.LastTS != "" {
			if lt, err := time.Parse(time.RFC3339Nano, se.LastTS); err == nil {
				diff := lt.Sub(*anchorTime)
				if diff < 0 {
					diff = -diff
				}
				switch {
				case diff <= 24*time.Hour:
					sc *= 1.25
				case diff <= 7*24*time.Hour:
					sc *= 1.10
				case diff <= 30*24*time.Hour:
					sc *= 1.05
				}
			}
		}
		ranked = append(ranked, scoredSess{idx: sid, score: sc, hits: tokHits[sid], last: se.LastTS})
	}
	if len(ranked) == 0 {
		return nil, 0
	}
	slices.SortFunc(ranked, func(a, b scoredSess) int {
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		if n := strings.Compare(b.last, a.last); n != 0 {
			return n
		}
		ma, mb := sessions[a.idx].MtimeNano, sessions[b.idx].MtimeNano
		if ma != mb {
			if ma > mb {
				return -1
			}
			return 1
		}
		return strings.Compare(sessions[a.idx].SessionID, sessions[b.idx].SessionID)
	})
	totalMatched := len(ranked)
	if len(ranked) > maxCandidates {
		ranked = ranked[:maxCandidates]
	}
	out := make([]SessionCatalogEntry, len(ranked))
	for i, r := range ranked {
		out[i] = sessions[r.idx]
	}
	return out, totalMatched
}

func readCachedSessionPostingsBin(h *store.Home, entityID, sessionsDigest, govDigest string) (*binaryPostingsView, error) {
	if h.CachePath() == "" {
		return nil, os.ErrNotExist
	}
	if govDigest == "" {
		return nil, errors.New("session_postings.bin requires non-empty gov_digest")
	}
	binPath := filepath.Join(h.CachePath(), sessionPostingsBinFileName)
	if ff, ok := statFileFinger(binPath); ok {
		postingsMemMu.RLock()
		if hit, exists := postingsMem[binPath]; exists && hit.ff == ff && hit.view != nil &&
			hit.view.entityID == entityID && hit.view.sessionsDigest == sessionsDigest && hit.view.govDigest == govDigest {
			v := hit.view
			postingsMemMu.RUnlock()
			return v, nil
		}
		postingsMemMu.RUnlock()
	}
	root, err := store.OpenDirPinned(h.CachePath())
	if err != nil {
		return nil, err
	}
	defer root.Close()
	raw, err := store.ReadRegularBounded(root, sessionPostingsBinFileName, maxSessionCatalogBytes)
	if err != nil {
		return nil, err
	}
	view, err := openBinaryPostingsView(raw)
	if err != nil {
		return nil, err
	}
	if view.entityID != entityID || view.sessionsDigest != sessionsDigest || view.govDigest != govDigest {
		return nil, errors.New("session_postings.bin digest/governance mismatch")
	}
	if ff, ok := statFileFinger(binPath); ok {
		postingsMemMu.Lock()
		if len(postingsMem) >= 4 {
			clear(postingsMem)
		}
		postingsMem[binPath] = struct {
			ff   fileFinger
			view *binaryPostingsView
		}{ff: ff, view: view}
		postingsMemMu.Unlock()
	}
	return view, nil
}
