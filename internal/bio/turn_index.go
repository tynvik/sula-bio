package bio

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tynvik/sula-bio/internal/redact"
	"github.com/tynvik/sula-bio/internal/store"
)

const (
	turnIndexBinFileName = "turn_index.bin"
	turnIndexMagic       = "SBTI03\x00\x01"
	turnIndexHeaderSize  = 128
	turnDocRecSize       = 32
	turnDictBlockSize    = 64
	turnPostBlockSize    = 128
	turnDictDirEntrySize = 20
	turnPostDirEntrySize = 12
)

const (
	turnFlagRoleMask     uint16 = 0x0007
	turnFlagErased       uint16 = 1 << 3
	turnFlagHasSig       uint16 = 1 << 4
	turnFlagHasStructVer uint16 = 1 << 5
	turnFlagSpanShift    uint16 = 6
	turnFlagSpanMask     uint16 = 0x0003 << turnFlagSpanShift
)

func encodeTurnSpanClass(c SpanClass) uint16 {
	return (uint16(c) & 0x0003) << turnFlagSpanShift
}

func decodeTurnSpanClass(flags uint16) SpanClass {
	return SpanClass((flags & turnFlagSpanMask) >> turnFlagSpanShift)
}

func encodeTurnRole(role string) uint16 {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "user":
		return 0
	case "assistant":
		return 1
	case "tool":
		return 2
	case "system":
		return 3
	case "note":
		return 4
	default:
		return 5
	}
}

func decodeTurnRole(flags uint16) string {
	switch flags & turnFlagRoleMask {
	case 0:
		return "user"
	case 1:
		return "assistant"
	case 2:
		return "tool"
	case 3:
		return "system"
	case 4:
		return "note"
	default:
		return ""
	}
}

// TurnDocRec is a fixed 32-byte on-disk locator for a single session turn.
type TurnDocRec struct {
	FileID     uint32
	TurnSeq    uint32
	ByteOffset uint64
	ByteLen    uint32
	TSUnix     int64
	Flags      uint16
	DocLen     uint16
}

// TurnFileRec stores per-session file metadata addressable by FileID via ReadAt.
type TurnFileRec struct {
	SessionID  string
	Month      string
	RelPath    string
	Title      string
	Topic      string
	Scope      string
	Models     []string
	FirstTS    string
	LastTS     string
	Size       int64
	MtimeNano  int64
	TurnCount  uint32
	FirstDocID uint32
}

// TurnIndexHeader holds the fixed 128-byte header of local/turn_index.bin.
type TurnIndexHeader struct {
	Version       uint32
	Flags         uint32
	MetaOff       uint64
	MetaLen       uint64
	FileTableOff  uint64
	FileTableLen  uint64
	NumFiles      uint32
	NumDocs       uint32
	DocTableOff   uint64
	DictDirOff    uint64
	NumDictBlocks uint32
	NumTerms      uint32
	DictBlocksOff uint64
	DictBlocksLen uint64
	PostingsOff   uint64
	PostingsLen   uint64
	AvgDocLen     float64
}

// TurnIndexMeta holds identity & freshness binding for local/turn_index.bin.
type TurnIndexMeta struct {
	EntityID       string
	SessionsDigest string
	GovDigest      string
	BuiltAt        string
}

// TurnIndexQueryStats records exact I/O and work done during a single O(k) query.
type TurnIndexQueryStats struct {
	BytesRead     int64
	ReadAtCalls   int
	BlocksDecoded int
	DocsScored    int
	TermsFound    int
}

// TurnIndexHit is one candidate turn returned by Block-Max WAND over turn_index.bin.
type TurnIndexHit struct {
	DocID uint32
	Score float64
	Rec   TurnDocRec
}

// TurnIndexInputDoc is a minimal turn record used by BuildTurnIndexBytes.
type TurnIndexInputDoc struct {
	FileID       uint32
	TurnSeq      uint32
	ByteOffset   uint64
	ByteLen      uint32
	TSUnix       int64
	Flags        uint16
	HeaderTokens map[string]int
	BodyTokens   map[string]int
}

// TurnCompactDoc is an allocation-light turn input for streaming/synthetic scale tests.
type TurnCompactDoc struct {
	FileID     uint32
	TurnSeq    uint32
	ByteOffset uint64
	ByteLen    uint32
	TSUnix     int64
	Flags      uint16
	DocLen     uint16
	Terms      []string
	TFs        []uint16
}

type turnPosting struct {
	docID      uint32
	weightedTF uint16
	docLen     uint16
}

type turnDictEntry struct {
	term            string
	df              uint32
	maxImpactScaled uint16
	postOff         uint64
	numPostBlocks   uint32
	postByteLen     uint32
}

type turnPostBlockHeader struct {
	lastDocID       uint32
	maxImpactScaled uint16
	blockLen        uint16
	blockRelOff     uint32
}

// BuildTurnIndexBytes serializes files + turn docs into a compact, random-access,
// Block-Max WAND seekable binary index (SBTI02 format v1).
func BuildTurnIndexBytes(meta TurnIndexMeta, files []TurnFileRec, docs []TurnIndexInputDoc) ([]byte, error) {
	numDocs := len(docs)
	var sumDocLen float64
	docRecs := make([]TurnDocRec, numDocs)
	postingsByTerm := make(map[string][]turnPosting, min(65536, numDocs*4+16))

	for docIdx, d := range docs {
		docID := uint32(docIdx)
		tokLen := 0
		for _, c := range d.HeaderTokens {
			tokLen += c
		}
		for _, c := range d.BodyTokens {
			tokLen += c
		}
		if tokLen < 1 {
			tokLen = 1
		}
		if tokLen > 65535 {
			tokLen = 65535
		}
		dl := uint16(tokLen)
		sumDocLen += float64(dl)
		docRecs[docIdx] = TurnDocRec{
			FileID:     d.FileID,
			TurnSeq:    d.TurnSeq,
			ByteOffset: d.ByteOffset,
			ByteLen:    d.ByteLen,
			TSUnix:     d.TSUnix,
			Flags:      d.Flags,
			DocLen:     dl,
		}
		if d.Flags&turnFlagErased != 0 {
			continue
		}
		// Merge header (3x weight) and body (1x weight) term frequencies per turn.
		seen := make(map[string]uint16, len(d.HeaderTokens)+len(d.BodyTokens))
		for tok, c := range d.HeaderTokens {
			if !shouldIndexCatalogToken(tok) {
				continue
			}
			w := c * 3
			if w > 255 {
				w = 255
			}
			seen[tok] = uint16(w)
		}
		for tok, c := range d.BodyTokens {
			if !shouldIndexCatalogToken(tok) {
				continue
			}
			w := int(seen[tok]) + c
			if w > 255 {
				w = 255
			}
			seen[tok] = uint16(w)
		}
		for tok, wtf := range seen {
			postingsByTerm[tok] = append(postingsByTerm[tok], turnPosting{
				docID:      docID,
				weightedTF: wtf,
				docLen:     dl,
			})
		}
	}

	avgDocLen := 10.0
	if numDocs > 0 {
		avgDocLen = max(10.0, sumDocLen/float64(numDocs))
	}
	return buildTurnIndexFromPostings(meta, files, docRecs, postingsByTerm, avgDocLen)
}

// BuildTurnIndexFromCompactDocs builds a valid SBTI01 turn_index.bin without per-doc maps
// (ideal for 100k–1M+ scale verification even under -race).
func BuildTurnIndexFromCompactDocs(meta TurnIndexMeta, files []TurnFileRec, docs []TurnCompactDoc) ([]byte, error) {
	numDocs := len(docs)
	var sumDocLen float64
	docRecs := make([]TurnDocRec, numDocs)
	postingsByTerm := make(map[string][]turnPosting, min(65536, numDocs/4+64))
	for docIdx, d := range docs {
		docID := uint32(docIdx)
		dl := d.DocLen
		if dl == 0 {
			dl = uint16(max(1, len(d.Terms)))
		}
		sumDocLen += float64(dl)
		docRecs[docIdx] = TurnDocRec{
			FileID:     d.FileID,
			TurnSeq:    d.TurnSeq,
			ByteOffset: d.ByteOffset,
			ByteLen:    d.ByteLen,
			TSUnix:     d.TSUnix,
			Flags:      d.Flags,
			DocLen:     dl,
		}
		if d.Flags&turnFlagErased != 0 {
			continue
		}
		for ti, tok := range d.Terms {
			tf := uint16(1)
			if ti < len(d.TFs) && d.TFs[ti] > 0 {
				tf = d.TFs[ti]
			}
			postingsByTerm[tok] = append(postingsByTerm[tok], turnPosting{
				docID:      docID,
				weightedTF: tf,
				docLen:     dl,
			})
		}
	}
	avgDocLen := 10.0
	if numDocs > 0 {
		avgDocLen = max(10.0, sumDocLen/float64(numDocs))
	}
	return buildTurnIndexFromPostings(meta, files, docRecs, postingsByTerm, avgDocLen)
}

func buildTurnIndexFromPostings(meta TurnIndexMeta, files []TurnFileRec, docRecs []TurnDocRec, postingsByTerm map[string][]turnPosting, avgDocLen float64) ([]byte, error) {
	numDocs := len(docRecs)
	nDocsF := float64(max(1, numDocs))

	// Sort vocabulary lexicographically.
	terms := make([]string, 0, len(postingsByTerm))
	for tok := range postingsByTerm {
		terms = append(terms, tok)
	}
	slices.Sort(terms)

	// 1. Encode Meta section.
	var metaW binWriter
	metaW.putString(meta.EntityID)
	metaW.putString(meta.SessionsDigest)
	metaW.putString(meta.GovDigest)
	metaW.putString(meta.BuiltAt)

	// 2. Encode FileTable section: [NumFiles * 8B offsets] + [packed FileRecs].
	var fileData bytes.Buffer
	fileOffsets := make([]byte, len(files)*8)
	for i, f := range files {
		off := uint32(fileData.Len())
		var fw binWriter
		fw.putString(f.SessionID)
		fw.putString(f.Month)
		fw.putString(f.RelPath)
		fw.putString(f.Title)
		fw.putString(f.Topic)
		fw.putString(f.Scope)
		fw.putUvarint(uint64(len(f.Models)))
		for _, m := range f.Models {
			fw.putString(m)
		}
		fw.putString(f.FirstTS)
		fw.putString(f.LastTS)
		fw.putUint64LE(uint64(f.Size))
		fw.putUint64LE(uint64(f.MtimeNano))
		fw.putUint32LE(f.TurnCount)
		fw.putUint32LE(f.FirstDocID)
		fileData.Write(fw.buf)
		binary.LittleEndian.PutUint32(fileOffsets[i*8+0:], off)
		binary.LittleEndian.PutUint32(fileOffsets[i*8+4:], uint32(len(fw.buf)))
	}
	fileTableBytes := make([]byte, len(fileOffsets)+fileData.Len())
	copy(fileTableBytes, fileOffsets)
	copy(fileTableBytes[len(fileOffsets):], fileData.Bytes())

	// 3. Encode fixed-width DocTable (32 bytes per turn).
	docTableBytes := make([]byte, numDocs*turnDocRecSize)
	for i, r := range docRecs {
		base := i * turnDocRecSize
		binary.LittleEndian.PutUint32(docTableBytes[base+0:], r.FileID)
		binary.LittleEndian.PutUint32(docTableBytes[base+4:], r.TurnSeq)
		binary.LittleEndian.PutUint64(docTableBytes[base+8:], r.ByteOffset)
		binary.LittleEndian.PutUint32(docTableBytes[base+16:], r.ByteLen)
		binary.LittleEndian.PutUint64(docTableBytes[base+20:], uint64(r.TSUnix))
		binary.LittleEndian.PutUint16(docTableBytes[base+28:], r.Flags)
		binary.LittleEndian.PutUint16(docTableBytes[base+30:], r.DocLen)
	}

	// 4. Encode Segmented Block-Max Postings (128 docs per block).
	const k1 = 1.2
	const b = 0.65
	var postingsBuf bytes.Buffer
	postingsBuf.Grow(numDocs * 6)
	dictEntries := make([]turnDictEntry, len(terms))

	var vbuf [binary.MaxVarintLen64]byte
	var blkBuf bytes.Buffer
	for ti, tok := range terms {
		plist := postingsByTerm[tok]
		delete(postingsByTerm, tok)
		df := len(plist)
		idf := math.Log(1.0 + (nDocsF-float64(df)+0.5)/(float64(df)+0.5))
		if idf < 0.05 {
			idf = 0.05
		}

		numBlocks := (df + turnPostBlockSize - 1) / turnPostBlockSize
		blockHeaders := make([]byte, numBlocks*turnPostDirEntrySize)
		var blocksPayload bytes.Buffer

		var termMaxScaled uint16
		for bi := 0; bi < numBlocks; bi++ {
			start := bi * turnPostBlockSize
			end := min(df, start+turnPostBlockSize)
			blkBuf.Reset()
			var prevDoc uint32
			var blkMaxScaled uint16
			for j := start; j < end; j++ {
				p := plist[j]
				var delta uint64
				if j == start {
					delta = uint64(p.docID)
				} else {
					delta = uint64(p.docID - prevDoc)
				}
				prevDoc = p.docID
				n := binary.PutUvarint(vbuf[:], delta)
				blkBuf.Write(vbuf[:n])
				n = binary.PutUvarint(vbuf[:], uint64(p.weightedTF))
				blkBuf.Write(vbuf[:n])
				n = binary.PutUvarint(vbuf[:], uint64(p.docLen))
				blkBuf.Write(vbuf[:n])

				tfF := float64(p.weightedTF)
				bm25 := idf * (tfF * (k1 + 1.0)) / (tfF + k1*(1.0-b+b*(float64(p.docLen)/avgDocLen)))
				scaled := scaleTurnScore(bm25)
				if scaled > blkMaxScaled {
					blkMaxScaled = scaled
				}
			}
			if blkMaxScaled > termMaxScaled {
				termMaxScaled = blkMaxScaled
			}
			relOff := uint32(blocksPayload.Len())
			bLen := blkBuf.Len()
			blocksPayload.Write(blkBuf.Bytes())

			hb := bi * turnPostDirEntrySize
			binary.LittleEndian.PutUint32(blockHeaders[hb+0:], plist[end-1].docID)
			binary.LittleEndian.PutUint16(blockHeaders[hb+4:], blkMaxScaled)
			binary.LittleEndian.PutUint16(blockHeaders[hb+6:], uint16(min(65535, bLen)))
			binary.LittleEndian.PutUint32(blockHeaders[hb+8:], relOff)
		}

		postStart := uint64(postingsBuf.Len())
		postingsBuf.Write(blockHeaders)
		postingsBuf.Write(blocksPayload.Bytes())
		postLen := uint32(uint64(postingsBuf.Len()) - postStart)

		dictEntries[ti] = turnDictEntry{
			term:            tok,
			df:              uint32(df),
			maxImpactScaled: termMaxScaled,
			postOff:         postStart, // relative to PostingsOff until patched below
			numPostBlocks:   uint32(numBlocks),
			postByteLen:     postLen,
		}
	}

	// 5. Encode Dictionary Blocks (64 terms per block) and Sparse Directory.
	numDictBlocks := (len(dictEntries) + turnDictBlockSize - 1) / turnDictBlockSize
	var dictBlocksBuf bytes.Buffer
	var dirStrPool bytes.Buffer
	dirEntries := make([]byte, numDictBlocks*turnDictDirEntrySize)

	for bi := 0; bi < numDictBlocks; bi++ {
		start := bi * turnDictBlockSize
		end := min(len(dictEntries), start+turnDictBlockSize)
		blkStart := uint64(dictBlocksBuf.Len())

		var bw binWriter
		bw.buf = append(bw.buf, byte(end-start))
		for j := start; j < end; j++ {
			de := dictEntries[j]
			bw.putString(de.term)
			bw.putUvarint(uint64(de.df))
			bw.buf = append(bw.buf, byte(de.maxImpactScaled), byte(de.maxImpactScaled>>8))
			bw.putUvarint(de.postOff)
			bw.putUvarint(uint64(de.numPostBlocks))
			bw.putUvarint(uint64(de.postByteLen))
		}
		dictBlocksBuf.Write(bw.buf)

		firstTerm := dictEntries[start].term
		strOff := uint32(dirStrPool.Len())
		dirStrPool.WriteString(firstTerm)

		eb := bi * turnDictDirEntrySize
		binary.LittleEndian.PutUint32(dirEntries[eb+0:], strOff)
		binary.LittleEndian.PutUint32(dirEntries[eb+4:], uint32(len(firstTerm)))
		binary.LittleEndian.PutUint64(dirEntries[eb+8:], blkStart)
		binary.LittleEndian.PutUint32(dirEntries[eb+16:], uint32(len(bw.buf)))
	}
	dictDirBytes := make([]byte, len(dirEntries)+dirStrPool.Len())
	copy(dictDirBytes, dirEntries)
	copy(dictDirBytes[len(dirEntries):], dirStrPool.Bytes())

	// 6. Assemble final buffer with fixed 128-byte header + SHA-256 header checksum.
	metaOff := uint64(turnIndexHeaderSize)
	fileTableOff := metaOff + uint64(len(metaW.buf))
	docTableOff := fileTableOff + uint64(len(fileTableBytes))
	dictDirOff := docTableOff + uint64(len(docTableBytes))
	dictBlocksOff := dictDirOff + uint64(len(dictDirBytes))
	postingsOff := dictBlocksOff + uint64(dictBlocksBuf.Len())
	totalSize := postingsOff + uint64(postingsBuf.Len())

	out := make([]byte, totalSize)
	copy(out[0:8], turnIndexMagic)
	binary.LittleEndian.PutUint32(out[8:12], 1) // Version
	binary.LittleEndian.PutUint32(out[12:16], 0)
	binary.LittleEndian.PutUint64(out[16:24], metaOff)
	binary.LittleEndian.PutUint64(out[24:32], uint64(len(metaW.buf)))
	binary.LittleEndian.PutUint64(out[32:40], fileTableOff)
	binary.LittleEndian.PutUint64(out[40:48], uint64(len(fileTableBytes)))
	binary.LittleEndian.PutUint32(out[48:52], uint32(len(files)))
	binary.LittleEndian.PutUint32(out[52:56], uint32(numDocs))
	binary.LittleEndian.PutUint64(out[56:64], docTableOff)
	binary.LittleEndian.PutUint64(out[64:72], dictDirOff)
	binary.LittleEndian.PutUint32(out[72:76], uint32(numDictBlocks))
	binary.LittleEndian.PutUint32(out[76:80], uint32(len(terms)))
	binary.LittleEndian.PutUint64(out[80:88], dictBlocksOff)
	binary.LittleEndian.PutUint64(out[88:96], uint64(dictBlocksBuf.Len()))
	binary.LittleEndian.PutUint64(out[96:104], postingsOff)
	binary.LittleEndian.PutUint64(out[104:112], uint64(postingsBuf.Len()))
	binary.LittleEndian.PutUint64(out[112:120], math.Float64bits(avgDocLen))
	hSum := sha256.Sum256(out[0:120])
	copy(out[120:128], hSum[0:8])

	copy(out[metaOff:], metaW.buf)
	copy(out[fileTableOff:], fileTableBytes)
	copy(out[docTableOff:], docTableBytes)
	copy(out[dictDirOff:], dictDirBytes)
	copy(out[dictBlocksOff:], dictBlocksBuf.Bytes())
	copy(out[postingsOff:], postingsBuf.Bytes())
	return out, nil
}

func scaleTurnScore(s float64) uint16 {
	if s <= 0 {
		return 0
	}
	v := math.Ceil(s * 256.0)
	if v >= 65535 {
		return 65535
	}
	return uint16(v)
}

func unscaleTurnScore(s uint16) float64 {
	return float64(s) / 256.0
}

// TurnIndexReader provides zero-full-load O(log V + k) ReadAt access to local/turn_index.bin.
type TurnIndexReader struct {
	ra       io.ReaderAt
	size     int64
	closer   io.Closer
	Header   TurnIndexHeader
	Meta     TurnIndexMeta
	fileMemo map[uint32]TurnFileRec
}

// OpenTurnIndexFile opens a turn_index.bin file and validates ONLY its 128-byte header + meta section.
func OpenTurnIndexFile(path string) (*TurnIndexReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < turnIndexHeaderSize {
		_ = f.Close()
		return nil, errors.New("invalid turn_index.bin")
	}
	r, err := OpenTurnIndexReaderAt(f, st.Size())
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	r.closer = f
	return r, nil
}

// OpenTurnIndexReaderAt opens a TurnIndexReader over any io.ReaderAt (e.g. *os.File or *bytes.Reader).
func OpenTurnIndexReaderAt(ra io.ReaderAt, size int64) (*TurnIndexReader, error) {
	if size < turnIndexHeaderSize {
		return nil, errors.New("turn_index truncated header")
	}
	var hdrBuf [turnIndexHeaderSize]byte
	if _, err := ra.ReadAt(hdrBuf[:], 0); err != nil {
		return nil, err
	}
	if string(hdrBuf[0:8]) != turnIndexMagic {
		return nil, errors.New("bad turn_index.bin magic")
	}
	wantSum := sha256.Sum256(hdrBuf[0:120])
	if !bytes.Equal(hdrBuf[120:128], wantSum[0:8]) {
		return nil, errors.New("turn_index.bin header checksum mismatch")
	}
	hdr := TurnIndexHeader{
		Version:       binary.LittleEndian.Uint32(hdrBuf[8:12]),
		Flags:         binary.LittleEndian.Uint32(hdrBuf[12:16]),
		MetaOff:       binary.LittleEndian.Uint64(hdrBuf[16:24]),
		MetaLen:       binary.LittleEndian.Uint64(hdrBuf[24:32]),
		FileTableOff:  binary.LittleEndian.Uint64(hdrBuf[32:40]),
		FileTableLen:  binary.LittleEndian.Uint64(hdrBuf[40:48]),
		NumFiles:      binary.LittleEndian.Uint32(hdrBuf[48:52]),
		NumDocs:       binary.LittleEndian.Uint32(hdrBuf[52:56]),
		DocTableOff:   binary.LittleEndian.Uint64(hdrBuf[56:64]),
		DictDirOff:    binary.LittleEndian.Uint64(hdrBuf[64:72]),
		NumDictBlocks: binary.LittleEndian.Uint32(hdrBuf[72:76]),
		NumTerms:      binary.LittleEndian.Uint32(hdrBuf[76:80]),
		DictBlocksOff: binary.LittleEndian.Uint64(hdrBuf[80:88]),
		DictBlocksLen: binary.LittleEndian.Uint64(hdrBuf[88:96]),
		PostingsOff:   binary.LittleEndian.Uint64(hdrBuf[96:104]),
		PostingsLen:   binary.LittleEndian.Uint64(hdrBuf[104:112]),
		AvgDocLen:     math.Float64frombits(binary.LittleEndian.Uint64(hdrBuf[112:120])),
	}
	uSize := uint64(size)
	if hdr.Version != 1 || hdr.MetaOff+hdr.MetaLen > uSize || hdr.MetaLen > 1<<20 ||
		hdr.FileTableOff+hdr.FileTableLen > uSize ||
		hdr.DocTableOff+uint64(hdr.NumDocs)*turnDocRecSize > uSize ||
		hdr.DictBlocksOff+hdr.DictBlocksLen > uSize ||
		hdr.PostingsOff+hdr.PostingsLen > uSize {
		return nil, errors.New("turn_index.bin section bounds invalid")
	}
	metaBuf := make([]byte, hdr.MetaLen)
	if _, err := ra.ReadAt(metaBuf, int64(hdr.MetaOff)); err != nil {
		return nil, err
	}
	mr := binReader{data: metaBuf}
	var meta TurnIndexMeta
	var err error
	if meta.EntityID, err = mr.str(); err != nil {
		return nil, err
	}
	if meta.SessionsDigest, err = mr.str(); err != nil {
		return nil, err
	}
	if meta.GovDigest, err = mr.str(); err != nil {
		return nil, err
	}
	if meta.BuiltAt, err = mr.str(); err != nil {
		return nil, err
	}
	return &TurnIndexReader{
		ra:       ra,
		size:     size,
		Header:   hdr,
		Meta:     meta,
		fileMemo: make(map[uint32]TurnFileRec, 16),
	}, nil
}

func (r *TurnIndexReader) Close() error {
	if r != nil && r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

func (r *TurnIndexReader) readAtCounted(buf []byte, off int64, stats *TurnIndexQueryStats) error {
	if off < 0 || off+int64(len(buf)) > r.size {
		return errors.New("turn_index ReadAt out of bounds")
	}
	n, err := r.ra.ReadAt(buf, off)
	if stats != nil {
		stats.BytesRead += int64(n)
		stats.ReadAtCalls++
	}
	if err != nil {
		return err
	}
	if n != len(buf) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// ReadDocRec reads one fixed 32-byte TurnDocRec via single ReadAt syscall.
func (r *TurnIndexReader) ReadDocRec(docID uint32, stats *TurnIndexQueryStats) (TurnDocRec, error) {
	if docID >= r.Header.NumDocs {
		return TurnDocRec{}, errors.New("docID out of bounds")
	}
	var buf [turnDocRecSize]byte
	off := int64(r.Header.DocTableOff) + int64(docID)*turnDocRecSize
	if err := r.readAtCounted(buf[:], off, stats); err != nil {
		return TurnDocRec{}, err
	}
	return TurnDocRec{
		FileID:     binary.LittleEndian.Uint32(buf[0:4]),
		TurnSeq:    binary.LittleEndian.Uint32(buf[4:8]),
		ByteOffset: binary.LittleEndian.Uint64(buf[8:16]),
		ByteLen:    binary.LittleEndian.Uint32(buf[16:20]),
		TSUnix:     int64(binary.LittleEndian.Uint64(buf[20:28])),
		Flags:      binary.LittleEndian.Uint16(buf[28:30]),
		DocLen:     binary.LittleEndian.Uint16(buf[30:32]),
	}, nil
}

// ReadFileRec reads one TurnFileRec by FileID via O(1) offset lookup (memoized per reader).
func (r *TurnIndexReader) ReadFileRec(fileID uint32, stats *TurnIndexQueryStats) (TurnFileRec, error) {
	if rec, ok := r.fileMemo[fileID]; ok {
		return rec, nil
	}
	if fileID >= r.Header.NumFiles {
		return TurnFileRec{}, errors.New("fileID out of bounds")
	}
	var idxBuf [8]byte
	idxOff := int64(r.Header.FileTableOff) + int64(fileID)*8
	if err := r.readAtCounted(idxBuf[:], idxOff, stats); err != nil {
		return TurnFileRec{}, err
	}
	recOff := binary.LittleEndian.Uint32(idxBuf[0:4])
	recLen := binary.LittleEndian.Uint32(idxBuf[4:8])
	if recLen == 0 || recLen > 1<<20 {
		return TurnFileRec{}, errors.New("invalid file record length")
	}
	baseDataOff := int64(r.Header.FileTableOff) + int64(r.Header.NumFiles)*8
	payload := make([]byte, recLen)
	if err := r.readAtCounted(payload, baseDataOff+int64(recOff), stats); err != nil {
		return TurnFileRec{}, err
	}
	br := binReader{data: payload}
	var rec TurnFileRec
	var err error
	if rec.SessionID, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	if rec.Month, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	if rec.RelPath, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	if rec.Title, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	if rec.Topic, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	if rec.Scope, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	nMod, err := br.uvarint()
	if err != nil || nMod > 1024 {
		return TurnFileRec{}, errors.New("invalid models count")
	}
	if nMod > 0 {
		rec.Models = make([]string, int(nMod))
		for i := range rec.Models {
			if rec.Models[i], err = br.str(); err != nil {
				return TurnFileRec{}, err
			}
		}
	}
	if rec.FirstTS, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	if rec.LastTS, err = br.str(); err != nil {
		return TurnFileRec{}, err
	}
	sz, err := br.uint64LE()
	if err != nil {
		return TurnFileRec{}, err
	}
	mt, err := br.uint64LE()
	if err != nil {
		return TurnFileRec{}, err
	}
	if len(br.data)-br.pos < 8 {
		return TurnFileRec{}, errors.New("truncated file record tail")
	}
	rec.Size = int64(sz)
	rec.MtimeNano = int64(mt)
	rec.TurnCount = binary.LittleEndian.Uint32(br.data[br.pos : br.pos+4])
	rec.FirstDocID = binary.LittleEndian.Uint32(br.data[br.pos+4 : br.pos+8])
	r.fileMemo[fileID] = rec
	return rec, nil
}

func (r *TurnIndexReader) readDictDirEntry(bi int, stats *TurnIndexQueryStats) (firstTerm string, blkOff uint64, blkLen uint32, err error) {
	var eb [turnDictDirEntrySize]byte
	off := int64(r.Header.DictDirOff) + int64(bi)*turnDictDirEntrySize
	if err = r.readAtCounted(eb[:], off, stats); err != nil {
		return "", 0, 0, err
	}
	strOff := binary.LittleEndian.Uint32(eb[0:4])
	strLen := binary.LittleEndian.Uint32(eb[4:8])
	blkOff = binary.LittleEndian.Uint64(eb[8:16])
	blkLen = binary.LittleEndian.Uint32(eb[16:20])
	if strLen > 256 || blkLen > 1<<20 {
		return "", 0, 0, errors.New("invalid dict dir entry")
	}
	strPoolBase := int64(r.Header.DictDirOff) + int64(r.Header.NumDictBlocks)*turnDictDirEntrySize
	tb := make([]byte, strLen)
	if err = r.readAtCounted(tb, strPoolBase+int64(strOff), stats); err != nil {
		return "", 0, 0, err
	}
	return string(tb), blkOff, blkLen, nil
}

// lookupTerm executes O(log(NumTerms/64)) binary search via ReadAt over the sparse
// dictionary directory and reads ONLY the single matching dictionary block (~2 KB).
func (r *TurnIndexReader) lookupTerm(term string, stats *TurnIndexQueryStats) (turnDictEntry, bool, error) {
	if r.Header.NumDictBlocks == 0 || term == "" {
		return turnDictEntry{}, false, nil
	}
	lo, hi := 0, int(r.Header.NumDictBlocks)-1
	bestBlk := -1
	var bestOff uint64
	var bestLen uint32
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		ft, bo, bl, err := r.readDictDirEntry(mid, stats)
		if err != nil {
			return turnDictEntry{}, false, err
		}
		if ft <= term {
			bestBlk = mid
			bestOff = bo
			bestLen = bl
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if bestBlk < 0 {
		return turnDictEntry{}, false, nil
	}
	blkBuf := make([]byte, bestLen)
	if err := r.readAtCounted(blkBuf, int64(r.Header.DictBlocksOff+bestOff), stats); err != nil {
		return turnDictEntry{}, false, err
	}
	if len(blkBuf) < 1 {
		return turnDictEntry{}, false, errors.New("empty dict block")
	}
	cnt := int(blkBuf[0])
	br := binReader{data: blkBuf, pos: 1}
	for i := 0; i < cnt; i++ {
		t, err := br.str()
		if err != nil {
			return turnDictEntry{}, false, err
		}
		df, err := br.uvarint()
		if err != nil {
			return turnDictEntry{}, false, err
		}
		if len(br.data)-br.pos < 2 {
			return turnDictEntry{}, false, errors.New("truncated dict entry")
		}
		maxSc := binary.LittleEndian.Uint16(br.data[br.pos : br.pos+2])
		br.pos += 2
		pOff, err := br.uvarint()
		if err != nil {
			return turnDictEntry{}, false, err
		}
		nBlks, err := br.uvarint()
		if err != nil {
			return turnDictEntry{}, false, err
		}
		pLen, err := br.uvarint()
		if err != nil {
			return turnDictEntry{}, false, err
		}
		if t == term {
			return turnDictEntry{
				term:            t,
				df:              uint32(df),
				maxImpactScaled: maxSc,
				postOff:         pOff,
				numPostBlocks:   uint32(nBlks),
				postByteLen:     uint32(pLen),
			}, true, nil
		}
		if t > term {
			return turnDictEntry{}, false, nil
		}
	}
	return turnDictEntry{}, false, nil
}

type wandCursor struct {
	reader        *TurnIndexReader
	entry         turnDictEntry
	idf           float64
	termMaxScore  float64
	blockHeaders  []turnPostBlockHeader
	payloadBase   int64
	curBlockIdx   int
	decodedBlkIdx int
	blkDocs       []uint32
	blkTFs        []uint16
	blkLens       []uint16
	posInBlk      int
	curDoc        uint32
	exhausted     bool
}

const wandNoMoreDocs = uint32(math.MaxUint32)

func (r *TurnIndexReader) openCursor(de turnDictEntry, stats *TurnIndexQueryStats) (*wandCursor, error) {
	if de.numPostBlocks == 0 {
		return &wandCursor{curDoc: wandNoMoreDocs, exhausted: true}, nil
	}
	dirBytes := int(de.numPostBlocks) * turnPostDirEntrySize
	rawDir := make([]byte, dirBytes)
	baseOff := int64(r.Header.PostingsOff + de.postOff)
	if err := r.readAtCounted(rawDir, baseOff, stats); err != nil {
		return nil, err
	}
	headers := make([]turnPostBlockHeader, int(de.numPostBlocks))
	for i := range headers {
		hb := i * turnPostDirEntrySize
		headers[i] = turnPostBlockHeader{
			lastDocID:       binary.LittleEndian.Uint32(rawDir[hb+0:]),
			maxImpactScaled: binary.LittleEndian.Uint16(rawDir[hb+4:]),
			blockLen:        binary.LittleEndian.Uint16(rawDir[hb+6:]),
			blockRelOff:     binary.LittleEndian.Uint32(rawDir[hb+8:]),
		}
	}
	nDocsF := float64(max(1, int(r.Header.NumDocs)))
	idf := math.Log(1.0 + (nDocsF-float64(de.df)+0.5)/(float64(de.df)+0.5))
	if idf < 0.05 {
		idf = 0.05
	}
	c := &wandCursor{
		reader:        r,
		entry:         de,
		idf:           idf,
		termMaxScore:  unscaleTurnScore(de.maxImpactScaled),
		blockHeaders:  headers,
		payloadBase:   baseOff + int64(dirBytes),
		curBlockIdx:   0,
		decodedBlkIdx: -1,
	}
	if err := c.decodeCurrentBlock(stats); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *wandCursor) decodeBlock(bi int, stats *TurnIndexQueryStats) ([]uint32, []uint16, []uint16, error) {
	bh := c.blockHeaders[bi]
	raw := make([]byte, bh.blockLen)
	if err := c.reader.readAtCounted(raw, c.payloadBase+int64(bh.blockRelOff), stats); err != nil {
		return nil, nil, nil, err
	}
	if stats != nil {
		stats.BlocksDecoded++
	}
	docs := make([]uint32, 0, turnPostBlockSize)
	tfs := make([]uint16, 0, turnPostBlockSize)
	lens := make([]uint16, 0, turnPostBlockSize)
	pos := 0
	var cur uint32
	for pos < len(raw) {
		delta, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			return nil, nil, nil, errors.New("corrupt posting doc delta")
		}
		pos += n
		tf, n2 := binary.Uvarint(raw[pos:])
		if n2 <= 0 {
			return nil, nil, nil, errors.New("corrupt posting tf")
		}
		pos += n2
		dl, n3 := binary.Uvarint(raw[pos:])
		if n3 <= 0 {
			return nil, nil, nil, errors.New("corrupt posting docLen")
		}
		pos += n3
		if len(docs) == 0 {
			cur = uint32(delta)
		} else {
			cur += uint32(delta)
		}
		docs = append(docs, cur)
		tfs = append(tfs, uint16(tf))
		lens = append(lens, uint16(dl))
	}
	return docs, tfs, lens, nil
}

func (c *wandCursor) decodeCurrentBlock(stats *TurnIndexQueryStats) error {
	if c.curBlockIdx >= len(c.blockHeaders) {
		c.exhausted = true
		c.curDoc = wandNoMoreDocs
		return nil
	}
	if c.decodedBlkIdx == c.curBlockIdx {
		return nil
	}
	docs, tfs, lens, err := c.decodeBlock(c.curBlockIdx, stats)
	if err != nil {
		return err
	}
	if len(docs) == 0 {
		c.exhausted = true
		c.curDoc = wandNoMoreDocs
		return nil
	}
	c.blkDocs = docs
	c.blkTFs = tfs
	c.blkLens = lens
	c.decodedBlkIdx = c.curBlockIdx
	c.posInBlk = 0
	c.curDoc = docs[0]
	return nil
}

// advanceTo advances cursor to the first docID >= target, skipping whole blocks via
// blockHeaders WITHOUT reading or decompressing skipped blocks!
func (c *wandCursor) advanceTo(target uint32, stats *TurnIndexQueryStats) error {
	if c.exhausted || c.curDoc >= target {
		return nil
	}
	if c.curBlockIdx < len(c.blockHeaders) && c.blockHeaders[c.curBlockIdx].lastDocID < target {
		// Binary search remaining block headers.
		lo, hi := c.curBlockIdx+1, len(c.blockHeaders)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if c.blockHeaders[mid].lastDocID < target {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		c.curBlockIdx = lo
		if c.curBlockIdx >= len(c.blockHeaders) {
			c.exhausted = true
			c.curDoc = wandNoMoreDocs
			return nil
		}
		if err := c.decodeCurrentBlock(stats); err != nil {
			return err
		}
	} else if c.decodedBlkIdx != c.curBlockIdx {
		if err := c.decodeCurrentBlock(stats); err != nil {
			return err
		}
	}
	// Binary search inside decoded block.
	idx, _ := slices.BinarySearch(c.blkDocs[c.posInBlk:], target)
	c.posInBlk += idx
	if c.posInBlk >= len(c.blkDocs) {
		c.curBlockIdx++
		return c.decodeCurrentBlock(stats)
	}
	c.curDoc = c.blkDocs[c.posInBlk]
	return nil
}

func (c *wandCursor) blockMaxForDoc(target uint32) (float64, uint32) {
	if c.exhausted || c.curBlockIdx >= len(c.blockHeaders) {
		return 0, wandNoMoreDocs
	}
	if c.blockHeaders[c.curBlockIdx].lastDocID >= target {
		return unscaleTurnScore(c.blockHeaders[c.curBlockIdx].maxImpactScaled), c.blockHeaders[c.curBlockIdx].lastDocID
	}
	lo, hi := c.curBlockIdx+1, len(c.blockHeaders)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if c.blockHeaders[mid].lastDocID < target {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo >= len(c.blockHeaders) {
		return 0, wandNoMoreDocs
	}
	return unscaleTurnScore(c.blockHeaders[lo].maxImpactScaled), c.blockHeaders[lo].lastDocID
}

func (c *wandCursor) scoreCurrent(docLen uint16, avgDocLen float64) float64 {
	const k1 = 1.2
	const b = 0.65
	tfF := float64(c.blkTFs[c.posInBlk])
	return c.idf * (tfF * (k1 + 1.0)) / (tfF + k1*(1.0-b+b*(float64(max(1, int(docLen)))/avgDocLen)))
}

type turnHitHeap []TurnIndexHit

func (h turnHitHeap) Len() int { return len(h) }
func (h turnHitHeap) Less(i, j int) bool {
	if h[i].Score != h[j].Score {
		return h[i].Score < h[j].Score
	}
	if h[i].Rec.TSUnix != h[j].Rec.TSUnix {
		return h[i].Rec.TSUnix < h[j].Rec.TSUnix
	}
	return h[i].DocID > h[j].DocID
}
func (h turnHitHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *turnHitHeap) Push(x any)   { *h = append(*h, x.(TurnIndexHit)) }
func (h *turnHitHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// TurnDocFilter optionally filters TurnDocRecs during WAND scoring using only the 32-byte record.
type TurnDocFilter struct {
	RoleMask   int8 // -1 = any; 0..4 = exact encoded role
	SinceUnix  int64
	UntilUnix  int64
	RequireSig bool
}

func (f TurnDocFilter) matches(rec TurnDocRec) bool {
	if rec.Flags&turnFlagErased != 0 {
		return false
	}
	if f.RoleMask >= 0 && int8(rec.Flags&turnFlagRoleMask) != f.RoleMask {
		return false
	}
	if f.RequireSig && rec.Flags&turnFlagHasSig == 0 {
		return false
	}
	if f.SinceUnix > 0 && rec.TSUnix > 0 && rec.TSUnix < f.SinceUnix {
		return false
	}
	if f.UntilUnix > 0 && rec.TSUnix > 0 && rec.TSUnix > f.UntilUnix {
		return false
	}
	return true
}

// QueryTopK executes scale-agnostic O(|terms| * log V + k) Block-Max WAND retrieval
// over turn_index.bin, returning at most topK winning TurnDocRecs without ever
// deserializing full postings or scanning O(N) documents.
func (r *TurnIndexReader) QueryTopK(queryTerms []string, topK int, filter TurnDocFilter) ([]TurnIndexHit, TurnIndexQueryStats, error) {
	var stats TurnIndexQueryStats
	if topK <= 0 {
		topK = 20
	}
	if r.Header.NumDocs == 0 || len(queryTerms) == 0 {
		return nil, stats, nil
	}

	// Deduplicate and resolve query terms via O(log V) dictionary ReadAt.
	seenTerm := make(map[string]bool, len(queryTerms))
	var dictHits []turnDictEntry
	for _, rawTok := range queryTerms {
		tok := strings.ToLower(strings.TrimSpace(rawTok))
		if tok == "" || seenTerm[tok] {
			continue
		}
		seenTerm[tok] = true
		de, ok, err := r.lookupTerm(tok, &stats)
		if err != nil {
			return nil, stats, err
		}
		if ok && de.numPostBlocks > 0 {
			dictHits = append(dictHits, de)
			stats.TermsFound++
		}
	}
	if len(dictHits) == 0 {
		return nil, stats, nil
	}

	h := &turnHitHeap{}
	heap.Init(h)
	threshold := 0.0
	hasRecFilter := filter.RoleMask >= 0 || filter.SinceUnix > 0 || filter.UntilUnix > 0 || filter.RequireSig
	pushScoredDoc := func(docID uint32, sc float64) {
		if h.Len() >= topK && sc < (*h)[0].Score {
			return
		}
		var rec TurnDocRec
		if hasRecFilter {
			var rErr error
			rec, rErr = r.ReadDocRec(docID, &stats)
			if rErr != nil || !filter.matches(rec) {
				return
			}
		}
		hit := TurnIndexHit{DocID: docID, Score: sc, Rec: rec}
		if h.Len() < topK {
			heap.Push(h, hit)
			if h.Len() == topK {
				threshold = (*h)[0].Score
			}
			return
		}
		if hit.Score > (*h)[0].Score || (hit.Score == (*h)[0].Score && hit.DocID > (*h)[0].DocID) {
			(*h)[0] = hit
			heap.Fix(h, 0)
			threshold = (*h)[0].Score
		}
	}
	hydrateFinal := func(hits []TurnIndexHit) []TurnIndexHit {
		if hasRecFilter {
			return hits
		}
		out := make([]TurnIndexHit, 0, len(hits))
		for _, it := range hits {
			rec, rErr := r.ReadDocRec(it.DocID, &stats)
			if rErr != nil || rec.Flags&turnFlagErased != 0 {
				continue
			}
			it.Rec = rec
			out = append(out, it)
		}
		return out
	}

	// Fast-path for single-term query: sort block headers by maxImpactScaled desc and
	// ReadAt ONLY the highest-impact blocks until blockMax <= threshold!
	// Zero ReadDocRec syscalls during scoring when no doc-level filter is active!
	if len(dictHits) == 1 {
		c, err := r.openCursor(dictHits[0], &stats)
		if err != nil {
			return nil, stats, err
		}
		order := make([]int, len(c.blockHeaders))
		for i := range order {
			order[i] = i
		}
		slices.SortFunc(order, func(a, b int) int {
			ma, mb := c.blockHeaders[a].maxImpactScaled, c.blockHeaders[b].maxImpactScaled
			if ma != mb {
				if ma > mb {
					return -1
				}
				return 1
			}
			// Prefer newer blocks (higher docID) on equal upper bound.
			return b - a
		})
		const maxSingleTermBlocks = 8
		const k1 = 1.2
		const b = 0.65
		decodedCount := 0
		for _, bi := range order {
			if h.Len() >= topK && unscaleTurnScore(c.blockHeaders[bi].maxImpactScaled) <= threshold+(1.0/256.0) {
				break
			}
			if h.Len() >= topK && decodedCount >= maxSingleTermBlocks {
				break
			}
			var docs []uint32
			var tfs, lens []uint16
			if bi == c.decodedBlkIdx {
				docs, tfs, lens = c.blkDocs, c.blkTFs, c.blkLens
			} else {
				docs, tfs, lens, err = c.decodeBlock(bi, &stats)
				if err != nil {
					return nil, stats, err
				}
			}
			decodedCount++
			for i, docID := range docs {
				stats.DocsScored++
				tfF := float64(tfs[i])
				dl := max(1, int(lens[i]))
				sc := c.idf * (tfF * (k1 + 1.0)) / (tfF + k1*(1.0-b+b*(float64(dl)/r.Header.AvgDocLen)))
				pushScoredDoc(docID, sc)
			}
		}
		return hydrateFinal(finalizeTurnHeap(h)), stats, nil
	}

	// Multi-term Block-Max WAND with rare-term priming:
	cursors := make([]*wandCursor, 0, len(dictHits))
	for _, de := range dictHits {
		c, err := r.openCursor(de, &stats)
		if err != nil {
			return nil, stats, err
		}
		if !c.exhausted {
			cursors = append(cursors, c)
		}
	}
	if len(cursors) == 0 {
		return nil, stats, nil
	}

	scoredDocs := make(map[uint32]bool, topK*2)
	byDF := slices.Clone(cursors)
	slices.SortFunc(byDF, func(a, b *wandCursor) int {
		if a.entry.df != b.entry.df {
			if a.entry.df < b.entry.df {
				return -1
			}
			return 1
		}
		return strings.Compare(a.entry.term, b.entry.term)
	})
	rarest := byDF[0]
	primeBlocks := make([]int, len(rarest.blockHeaders))
	for i := range primeBlocks {
		primeBlocks[i] = i
	}
	slices.SortFunc(primeBlocks, func(a, b int) int {
		ma, mb := rarest.blockHeaders[a].maxImpactScaled, rarest.blockHeaders[b].maxImpactScaled
		if ma != mb {
			if ma > mb {
				return -1
			}
			return 1
		}
		return a - b
	})
	if len(primeBlocks) > 8 {
		primeBlocks = primeBlocks[:8]
	}
	slices.Sort(primeBlocks)
	for _, bi := range primeBlocks {
		var docs []uint32
		var tfs, lens []uint16
		var err error
		if bi == rarest.decodedBlkIdx {
			docs, tfs, lens = rarest.blkDocs, rarest.blkTFs, rarest.blkLens
		} else {
			docs, tfs, lens, err = rarest.decodeBlock(bi, &stats)
			if err != nil {
				return nil, stats, err
			}
		}
		const k1 = 1.2
		const b = 0.65
		for idx, docID := range docs {
			if scoredDocs[docID] {
				continue
			}
			scoredDocs[docID] = true
			stats.DocsScored++
			dl := lens[idx]
			tfF := float64(tfs[idx])
			sc := rarest.idf * (tfF * (k1 + 1.0)) / (tfF + k1*(1.0-b+b*(float64(max(1, int(dl)))/r.Header.AvgDocLen)))
			matchedTerms := 1
			for _, oc := range byDF[1:] {
				if err := oc.advanceTo(docID, &stats); err != nil {
					return nil, stats, err
				}
				if !oc.exhausted && oc.curDoc == docID {
					sc += oc.scoreCurrent(dl, r.Header.AvgDocLen)
					matchedTerms++
				}
			}
			if matchedTerms > 1 {
				sc *= 1.0 + 0.35*float64(matchedTerms-1)
			}
			pushScoredDoc(docID, sc)
		}
	}

	// Step B: Reset cursors to block 0 and run bounded Block-Max WAND.
	for _, c := range cursors {
		c.curBlockIdx = 0
		c.exhausted = false
		if c.decodedBlkIdx == 0 && len(c.blkDocs) > 0 {
			c.posInBlk = 0
			c.curDoc = c.blkDocs[0]
		} else {
			if err := c.decodeCurrentBlock(&stats); err != nil {
				return nil, stats, err
			}
		}
	}

	const maxWANDIterations = 2048
	iters := 0
	for len(cursors) > 0 && iters < maxWANDIterations {
		iters++
		slices.SortFunc(cursors, func(a, b *wandCursor) int {
			if a.curDoc < b.curDoc {
				return -1
			}
			if a.curDoc > b.curDoc {
				return 1
			}
			return 0
		})
		for len(cursors) > 0 && cursors[len(cursors)-1].exhausted {
			cursors = cursors[:len(cursors)-1]
		}
		if len(cursors) == 0 {
			break
		}
		pivot := -1
		upperSum := 0.0
		for i, c := range cursors {
			upperSum += c.termMaxScore
			coordUpper := upperSum * (1.0 + 0.35*float64(i))
			if coordUpper > threshold || h.Len() < topK {
				pivot = i
				break
			}
		}
		if pivot < 0 {
			break
		}
		pivotDoc := cursors[pivot].curDoc
		if pivotDoc == wandNoMoreDocs {
			break
		}
		for pivot+1 < len(cursors) && cursors[pivot+1].curDoc == pivotDoc {
			pivot++
		}

		blkUpper := 0.0
		shallowEnd := wandNoMoreDocs
		for i := 0; i <= pivot; i++ {
			bm, bend := cursors[i].blockMaxForDoc(pivotDoc)
			blkUpper += bm
			if bend < shallowEnd {
				shallowEnd = bend
			}
		}
		coordMax := 1.0 + 0.35*float64(pivot)
		quantSlack := float64(pivot+1) / 256.0
		if h.Len() >= topK && blkUpper*coordMax <= threshold+quantSlack*coordMax {
			nextTarget := shallowEnd + 1
			if nextTarget <= pivotDoc {
				nextTarget = pivotDoc + 1
			}
			if err := cursors[0].advanceTo(nextTarget, &stats); err != nil {
				return nil, stats, err
			}
			continue
		}

		if cursors[0].curDoc == pivotDoc {
			if !scoredDocs[pivotDoc] {
				scoredDocs[pivotDoc] = true
				stats.DocsScored++
				dl := cursors[0].blkLens[cursors[0].posInBlk]
				sc := 0.0
				matchedTerms := 0
				for i := 0; i < len(cursors) && cursors[i].curDoc == pivotDoc; i++ {
					sc += cursors[i].scoreCurrent(dl, r.Header.AvgDocLen)
					matchedTerms++
				}
				if len(dictHits) > 1 && matchedTerms > 1 {
					sc *= 1.0 + 0.35*float64(matchedTerms-1)
				}
				pushScoredDoc(pivotDoc, sc)
			}
			nextDoc := pivotDoc + 1
			for i := 0; i < len(cursors) && cursors[i].curDoc == pivotDoc; i++ {
				if err := cursors[i].advanceTo(nextDoc, &stats); err != nil {
					return nil, stats, err
				}
			}
		} else {
			if err := cursors[0].advanceTo(pivotDoc, &stats); err != nil {
				return nil, stats, err
			}
		}
	}

	return hydrateFinal(finalizeTurnHeap(h)), stats, nil
}

func finalizeTurnHeap(h *turnHitHeap) []TurnIndexHit {
	out := make([]TurnIndexHit, h.Len())
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = heap.Pop(h).(TurnIndexHit)
	}
	return out
}

// --- TurnIndex Build & Integration with Session Search ---

func turnIndexBinPath(h *store.Home) string {
	if h == nil || h.CachePath() == "" {
		return ""
	}
	return filepath.Join(h.CachePath(), turnIndexBinFileName)
}

// openFreshTurnIndex opens local/turn_index.bin ONLY if its 128-byte header + meta
// strictly match (entityID, sessionsDigest, govDigest). Performs < 1 KB ReadAt.
func openFreshTurnIndex(h *store.Home, entityID, sessionsDigest, govDigest string) (*TurnIndexReader, bool) {
	p := turnIndexBinPath(h)
	if p == "" || sessionsDigest == "" || govDigest == "" {
		return nil, false
	}
	r, err := OpenTurnIndexFile(p)
	if err != nil {
		return nil, false
	}
	if r.Meta.EntityID != entityID || r.Meta.SessionsDigest != sessionsDigest || r.Meta.GovDigest != govDigest {
		_ = r.Close()
		return nil, false
	}
	return r, true
}

// buildTurnIndexFromDisk builds local/turn_index.bin in parallel across session JSONL files
// with exact raw-file (byteOffset, byteLen) per turn line.
func buildTurnIndexFromDisk(h *store.Home, cfg ConfigV3, metaCat *SessionCatalog, govDigest string, now time.Time) ([]byte, error) {
	return buildTurnIndexFromDiskCtx(context.Background(), h, cfg, metaCat, govDigest, now)
}

const (
	maxTurnIndexAssistantBodyTerms = 512
	maxTurnIndexPasteBodyTerms     = 128
)

func appendBoundedBodyTerms(seen map[string]uint16, body map[string]int, capN int) {
	if len(body) == 0 {
		return
	}
	if capN <= 0 {
		for tok, c := range body {
			if !shouldIndexCatalogToken(tok) {
				continue
			}
			w := int(seen[tok]) + c
			if w > 255 {
				w = 255
			}
			seen[tok] = uint16(w)
		}
		return
	}
	type tfPair struct {
		tok string
		tf  int
	}
	var cands []tfPair
	for tok, c := range body {
		if !shouldIndexCatalogToken(tok) || c <= 0 {
			continue
		}
		cands = append(cands, tfPair{tok: tok, tf: c})
	}
	if len(cands) > capN {
		slices.SortFunc(cands, func(a, b tfPair) int {
			if a.tf != b.tf {
				if a.tf > b.tf {
					return -1
				}
				return 1
			}
			return strings.Compare(a.tok, b.tok)
		})
		cands = cands[:capN]
	}
	for _, kv := range cands {
		w := int(seen[kv.tok]) + kv.tf
		if w > 255 {
			w = 255
		}
		seen[kv.tok] = uint16(w)
	}
}

func buildTurnIndexFromDiskCtx(ctx context.Context, h *store.Home, cfg ConfigV3, metaCat *SessionCatalog, govDigest string, now time.Time) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if h == nil || h.SessionsRoot() == nil || metaCat == nil || len(metaCat.Sessions) == 0 {
		return nil, errors.New("no sessions to index")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nFiles := len(metaCat.Sessions)
	strictCtrl := len(cfg.ActiveControllers()) > 0
	var vOpts VerifySessionV2Options
	if strictCtrl {
		var err error
		vOpts, err = sessionVerifyOptsForConfigStrict(h, cfg)
		if err != nil {
			return nil, err
		}
	}

	estTurns := 0
	for _, se := range metaCat.Sessions {
		if se.TurnCount > 0 {
			estTurns += se.TurnCount
		} else {
			estTurns += 4
		}
	}

	// Stream one session file at a time (bounded RAM, zero multi-goroutine file stampede,
	// zero 74k-turn []TurnIndexInputDoc map retention, and string-cloned interned dictionary
	// keys so substring tokens never pin raw turn buffers in heap).
	files := make([]TurnFileRec, nFiles)
	docRecs := make([]TurnDocRec, 0, estTurns)
	postingsByTerm := make(map[string][]turnPosting, min(65536, estTurns*2+64))
	internTerm := make(map[string]string, min(65536, estTurns*2+64))
	intern := func(tok string) string {
		if s, ok := internTerm[tok]; ok {
			return s
		}
		c := strings.Clone(tok)
		internTerm[c] = c
		return c
	}

	var sumDocLen float64
	for fi, se := range metaCat.Sessions {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		frec := TurnFileRec{
			SessionID: se.SessionID,
			Month:     se.Month,
			RelPath:   se.RelPath,
			Title:     se.Title,
			Topic:     se.Topic,
			Scope:     se.Scope,
			Models:    se.Models,
			FirstTS:   se.FirstTS,
			LastTS:    se.LastTS,
			Size:      se.Size,
			MtimeNano: se.MtimeNano,
		}
		raw, err := store.ReadRegularBounded(h.SessionsRoot(), se.RelPath, MaxSessionFileBytes+1)
		if err != nil {
			return nil, fmt.Errorf("read session %s: %w", se.RelPath, err)
		}
		if strictCtrl {
			if _, vErr := ParseSessionFileWithOptions(raw, cfg.EntityID, se.SessionID, vOpts); vErr != nil {
				return nil, fmt.Errorf("verify session %s: %w", se.RelPath, vErr)
			}
		}
		docs, effTitle, effTopic, effScope, models, firstTS, lastTS, pErr := scanSessionRawForTurnIndex(raw, cfg.EntityID, se.SessionID, uint32(fi))
		raw = nil
		if pErr != nil {
			return nil, fmt.Errorf("parse session %s: %w", se.RelPath, pErr)
		}
		if frec.Title == "" && effTitle != "" {
			frec.Title = strings.Clone(effTitle)
		}
		if frec.Topic == "" && effTopic != "" {
			frec.Topic = strings.Clone(effTopic)
		}
		if frec.Scope == "" && effScope != "" {
			frec.Scope = strings.Clone(effScope)
		}
		if len(frec.Models) == 0 && len(models) > 0 {
			clonedModels := make([]string, len(models))
			for mi, mv := range models {
				clonedModels[mi] = strings.Clone(mv)
			}
			frec.Models = clonedModels
		}
		if frec.FirstTS == "" && firstTS != "" {
			frec.FirstTS = strings.Clone(firstTS)
		}
		if frec.LastTS == "" && lastTS != "" {
			frec.LastTS = strings.Clone(lastTS)
		}
		frec.FirstDocID = uint32(len(docRecs))
		frec.TurnCount = uint32(len(docs))
		files[fi] = frec

		for di := range docs {
			d := &docs[di]
			docID := uint32(len(docRecs))
			tokLen := 0
			for _, c := range d.HeaderTokens {
				tokLen += c
			}
			for _, c := range d.BodyTokens {
				tokLen += c
			}
			if tokLen < 1 {
				tokLen = 1
			}
			if tokLen > 65535 {
				tokLen = 65535
			}
			dl := uint16(tokLen)
			sumDocLen += float64(dl)
			docRecs = append(docRecs, TurnDocRec{
				FileID:     d.FileID,
				TurnSeq:    d.TurnSeq,
				ByteOffset: d.ByteOffset,
				ByteLen:    d.ByteLen,
				TSUnix:     d.TSUnix,
				Flags:      d.Flags,
				DocLen:     dl,
			})
			if d.Flags&turnFlagErased != 0 {
				d.HeaderTokens = nil
				d.BodyTokens = nil
				continue
			}
			seen := make(map[string]uint16, min(256, len(d.HeaderTokens)+len(d.BodyTokens)))
			for tok, c := range d.HeaderTokens {
				if !shouldIndexCatalogToken(tok) {
					continue
				}
				w := c * 3
				if w > 255 {
					w = 255
				}
				seen[tok] = uint16(w)
			}
			bodyCap := 0 // SpanOwner stays 100% uncapped and lossless.
			switch decodeTurnSpanClass(d.Flags) {
			case SpanAssistant:
				bodyCap = maxTurnIndexAssistantBodyTerms
			case SpanTool, SpanPaste:
				bodyCap = maxTurnIndexPasteBodyTerms
			}
			appendBoundedBodyTerms(seen, d.BodyTokens, bodyCap)
			d.HeaderTokens = nil
			d.BodyTokens = nil
			for tok, wtf := range seen {
				itok := intern(tok)
				postingsByTerm[itok] = append(postingsByTerm[itok], turnPosting{
					docID:      docID,
					weightedTF: wtf,
					docLen:     dl,
				})
			}
		}
		docs = nil
	}

	internTerm = nil
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	numDocs := len(docRecs)
	avgDocLen := 10.0
	if numDocs > 0 {
		avgDocLen = max(10.0, sumDocLen/float64(numDocs))
	}
	meta := TurnIndexMeta{
		EntityID:       cfg.EntityID,
		SessionsDigest: metaCat.SessionsDigest,
		GovDigest:      govDigest,
		BuiltAt:        now.UTC().Format(time.RFC3339Nano),
	}
	binData, err := buildTurnIndexFromPostings(meta, files, docRecs, postingsByTerm, avgDocLen)
	files = nil
	docRecs = nil
	postingsByTerm = nil
	if nFiles >= 128 || numDocs >= 2048 {
		runtime.GC()
		debug.FreeOSMemory()
	}
	return binData, err
}

// EnsureTurnIndexFresh checks whether local/turn_index.bin matches the current
// session catalog digest and, if missing or stale, rebuilds and persists it
// atomically then returns scratch memory to the OS. Intended for short-lived
// harvest runs so long-lived MCP servers avoid full on-demand rebuilds.
func (s *Service) EnsureTurnIndexFresh(ctx context.Context, h *store.Home, cfg ConfigV3) (bool, error) {
	if h == nil || h.SessionsRoot() == nil || !cfg.FormatAccess.CanWrite() || h.CachePath() == "" || !h.PotentiallyWritable() || cfg.RoleKind == "backup_readonly" {
		return false, nil
	}
	metaCat, okMeta := loadSessionMetaIfFresh(h, cfg)
	if !okMeta {
		diskFiles, dErr := scanSessionFilesMeta(h.SessionsRoot())
		if dErr != nil || len(diskFiles) == 0 {
			return false, dErr
		}
		if cErr := s.CompactOrRefreshIndex(ctx, h, cfg); cErr != nil {
			return false, cErr
		}
		return true, nil
	}
	if metaCat == nil || len(metaCat.Sessions) == 0 || metaCat.GovDigest == "" {
		return false, nil
	}
	if r, fresh := openFreshTurnIndex(h, cfg.EntityID, metaCat.SessionsDigest, metaCat.GovDigest); fresh {
		_ = r.Close()
		return false, nil
	}
	binData, bErr := buildTurnIndexFromDiskCtx(ctx, h, cfg, metaCat, metaCat.GovDigest, s.now())
	if bErr != nil {
		return false, bErr
	}
	if len(binData) == 0 {
		return false, nil
	}
	var writeErr error
	trySelfHealDerivedCache(h, cfg, true, func(writeFn func(string, []byte) error) error {
		writeErr = writeFn(turnIndexBinFileName, binData)
		return writeErr
	})
	binData = nil
	debug.FreeOSMemory()
	if writeErr != nil {
		return false, writeErr
	}
	return true, nil
}

func scanSessionRawForTurnIndex(raw []byte, entityID, sessionID string, fileID uint32) ([]TurnIndexInputDoc, string, string, string, []string, string, string, error) {
	if len(raw) == 0 {
		return nil, "", "", "", nil, "", "", nil
	}
	if len(raw) > MaxSessionFileBytes {
		return nil, "", "", "", nil, "", "", fail(ErrSessionCorrupt, "session exceeds max file size")
	}
	var docs []TurnIndexInputDoc
	var effTitle, effTopic, effScope, firstTS, lastTS string
	modelSet := map[string]bool{}

	offset := 0
	seq := 0
	echo := NewEchoWindow()
	for offset < len(raw) {
		endRel := bytes.IndexByte(raw[offset:], '\n')
		if endRel < 0 {
			return nil, "", "", "", nil, "", "", fail(ErrSessionCorrupt, fmt.Sprintf("session %s unterminated trailing line", sessionID))
		}
		lineRaw := raw[offset : offset+endRel]
		lineClean := bytes.TrimSuffix(lineRaw, []byte{'\r'})
		if len(lineClean) > MaxSessionLineBytes {
			return nil, "", "", "", nil, "", "", fail(ErrSessionCorrupt, "session line exceeds max size")
		}
		seq++
		t, err := parseSingleTurnLineFast(lineClean, entityID, sessionID, seq)
		if err != nil {
			return nil, "", "", "", nil, "", "", err
		}
		if firstTS == "" {
			firstTS = t.Timestamp
		}
		lastTS = t.Timestamp
		if !t.Erased {
			if t.Title != "" {
				effTitle = t.Title
			}
			if t.Topic != "" {
				effTopic = t.Topic
			}
			if t.Scope != "" && effScope == "" {
				effScope = t.Scope
			}
			if t.Model != "" {
				modelSet[t.Model] = true
			}
		}
		var tsUnix int64
		if ts, tErr := time.Parse(time.RFC3339Nano, t.Timestamp); tErr == nil {
			tsUnix = ts.UTC().Unix()
		}
		flags := encodeTurnRole(t.Role)
		if t.Erased {
			flags |= turnFlagErased
		} else {
			spans := ClassifyTurn(&t, echo)
			echo.RecordTurn(&t, spans)
			flags |= encodeTurnSpanClass(DominantSpanClass(spans))
		}
		if t.Sig != "" && t.Signer != "" {
			flags |= turnFlagHasSig
		}
		var hdrToks, bodyToks map[string]int
		if !t.Erased {
			hdrStr := strings.TrimSpace(strings.Join([]string{t.Title, t.Topic, strings.Join(t.Tags, " "), t.Summary}, " "))
			if hdrStr != "" {
				hdrToks = TokenizeMultilingual(stripRedactedPlaceholders(hdrStr))
			}
			if t.Content != "" {
				bodyToks = TokenizeMultilingual(stripRedactedPlaceholders(t.Content))
			}
		}
		docs = append(docs, TurnIndexInputDoc{
			FileID:       fileID,
			TurnSeq:      uint32(seq),
			ByteOffset:   uint64(offset),
			ByteLen:      uint32(len(lineRaw)),
			TSUnix:       tsUnix,
			Flags:        flags,
			HeaderTokens: hdrToks,
			BodyTokens:   bodyToks,
		})
		offset += endRel + 1
	}
	var models []string
	for m := range modelSet {
		models = append(models, m)
	}
	slices.Sort(models)
	return docs, effTitle, effTopic, effScope, models, firstTS, lastTS, nil
}

func parseSingleTurnLineFast(line []byte, entityID, expectedSessionID string, expectedSeq int) (SessionTurn, error) {
	var wire struct {
		ChainHash  string         `json:"chain_hash"`
		Erased     bool           `json:"erased"`
		Salt       string         `json:"salt"`
		Sig        string         `json:"sig"`
		Signer     string         `json:"signer"`
		Env        map[string]any `json:"env"`
		ContentObj map[string]any `json:"content_obj"`
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&wire); err != nil || wire.Env == nil {
		return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s corrupt JSON at turn %d", expectedSessionID, expectedSeq))
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s trailing JSON at turn %d", expectedSessionID, expectedSeq))
	}
	if stringField(wire.Env, "entity_id") != entityID || stringField(wire.Env, "format") != SessionTurnV2Format {
		return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s invalid entity_id/format at turn %d", expectedSessionID, expectedSeq))
	}
	seqNum, okSeq := wire.Env["turn_seq"].(json.Number)
	seqVal, seqErr := parseExactPositiveIntToken(string(seqNum))
	hexHash, okChain := strings.CutPrefix(wire.ChainHash, "sha256:")
	turnID := stringField(wire.Env, "turn_id")
	tidHex, okTID := strings.CutPrefix(turnID, "sk-")
	if !okSeq || seqErr != nil || (expectedSeq > 0 && seqVal != expectedSeq) || !okChain || !hex64.MatchString(hexHash) || !okTID || !hex64.MatchString(tidHex) {
		return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s invalid turn_seq/chain_hash/turn_id at turn %d", expectedSessionID, expectedSeq))
	}
	ts := stringField(wire.Env, "recorded_at")
	var contentText, title, summary, actor, agent string
	if wire.Erased {
		if wire.Salt != "" || wire.ContentObj != nil {
			return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s erased turn %d retains salt/content_obj", expectedSessionID, expectedSeq))
		}
		contentText = "[ERASED]"
	} else {
		if !hex32.MatchString(wire.Salt) || wire.ContentObj == nil {
			return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s missing salt/content_obj at turn %d", expectedSessionID, expectedSeq))
		}
		saltBytes, err := hex.DecodeString(wire.Salt)
		if err != nil || len(saltBytes) != 16 {
			return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s invalid salt hex at turn %d", expectedSessionID, expectedSeq))
		}
		cJCS, err := MarshalJCS(wire.ContentObj, false)
		if err != nil {
			return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s non-canonical content_obj at turn %d: %v", expectedSessionID, expectedSeq, err))
		}
		wantC := "sha256:" + DomainSHA256Hex(DomainTurnContent, saltBytes, cJCS)
		if stringField(wire.Env, "content") != wantC {
			return SessionTurn{}, fail(ErrSessionCorrupt, fmt.Sprintf("session %s salted content commitment mismatch at turn %d", expectedSessionID, expectedSeq))
		}
		contentText = extractContentPartsText(wire.ContentObj)
		title = stringField(wire.ContentObj, "title")
		summary = stringField(wire.ContentObj, "summary")
		actor = stringField(wire.ContentObj, "actor")
		agent = stringField(wire.ContentObj, "agent")
		if cts := stringField(wire.ContentObj, "timestamp"); cts != "" {
			ts = cts
		}
	}
	signer := wire.Signer
	if signer == "" {
		signer = stringField(wire.Env, "signer")
	}
	client := stringField(wire.Env, "client")
	harness := stringField(wire.Env, "harness")
	if harness == "" {
		harness = client
	}
	return SessionTurn{
		Format:         SessionTurnV2Format,
		EntityID:       entityID,
		SessionID:      expectedSessionID,
		ConversationID: stringField(wire.Env, "conversation_id"),
		Client:         client,
		TurnSeq:        seqVal,
		TurnID:         turnID,
		Timestamp:      ts,
		RecordedAt:     stringField(wire.Env, "recorded_at"),
		Role:           stringField(wire.Env, "role"),
		Actor:          actor,
		Agent:          agent,
		Title:          title,
		Topic:          stringField(wire.Env, "topic"),
		Tags:           stringSliceField(wire.Env, "tags"),
		Summary:        summary,
		Content:        contentText,
		EvidenceRefs:   stringSliceField(wire.Env, "evidence_refs"),
		ActorRole:      stringField(wire.Env, "actor_role"),
		Model:          stringField(wire.Env, "model"),
		Harness:        harness,
		Machine:        stringField(wire.Env, "machine"),
		Voice:          stringField(wire.Env, "voice"),
		Scope:          stringField(wire.Env, "scope"),
		ChainHash:      wire.ChainHash,
		SHA256:         hexHash,
		Sig:            wire.Sig,
		Signer:         signer,
		Erased:         wire.Erased,
		ContentObj:     wire.ContentObj,
	}, nil
}

// ReadAllSpanClasses reads the compact fixed-width DocTable and FileTable from
// SBTI03 turn_index.bin to map every non-erased session turn ref to its cached SpanClass.
func (r *TurnIndexReader) ReadAllSpanClasses() map[string]SpanClass {
	if r == nil || r.Header.NumDocs == 0 || r.Header.NumFiles == 0 {
		return nil
	}
	sidByFile := make([]string, r.Header.NumFiles)
	for fi := uint32(0); fi < r.Header.NumFiles; fi++ {
		if frec, err := r.ReadFileRec(fi, nil); err == nil {
			sidByFile[fi] = frec.SessionID
		}
	}
	docBytes := int64(r.Header.NumDocs) * turnDocRecSize
	buf := make([]byte, docBytes)
	if err := r.readAtCounted(buf, int64(r.Header.DocTableOff), nil); err != nil {
		return nil
	}
	out := make(map[string]SpanClass, r.Header.NumDocs)
	for i := uint32(0); i < r.Header.NumDocs; i++ {
		base := int(i) * turnDocRecSize
		fileID := binary.LittleEndian.Uint32(buf[base+0 : base+4])
		turnSeq := binary.LittleEndian.Uint32(buf[base+4 : base+8])
		flags := binary.LittleEndian.Uint16(buf[base+28 : base+30])
		if flags&turnFlagErased != 0 || fileID >= r.Header.NumFiles || sidByFile[fileID] == "" {
			continue
		}
		out[formatSessionTurnRef(sidByFile[fileID], int(turnSeq))] = decodeTurnSpanClass(flags)
	}
	return out
}

// preadTurnAt reads and parses ONE exact turn line from a session JSONL file via ReadAt.
func preadTurnAt(sessRoot *os.Root, relPath, entityID, sessionID string, byteOffset uint64, byteLen uint32, expectedSeq int) (SessionTurn, error) {
	if sessRoot == nil || byteLen == 0 || byteLen > MaxSessionLineBytes+2 {
		return SessionTurn{}, fail(ErrSessionCorrupt, "invalid turn byte slice")
	}
	f, err := sessRoot.Open(relPath)
	if err != nil {
		return SessionTurn{}, err
	}
	defer f.Close()
	buf := make([]byte, byteLen)
	if _, err := f.ReadAt(buf, int64(byteOffset)); err != nil {
		return SessionTurn{}, err
	}
	telJSONLFilesOpened.Add(1)
	lineClean := bytes.TrimSuffix(buf, []byte{'\r'})
	return parseSingleTurnLineFast(lineClean, entityID, sessionID, expectedSeq)
}

// searchSessionsViaTurnIndex executes O(|query_terms| + k) session search using
// local/turn_index.bin + exact pread of ONLY the shortlisted winning turn slices.
// Returns (page, true, nil) when served by turn_index.bin, or (empty, false, nil)
// when turn_index.bin is unavailable (e.g. read-only ledger without prebuilt index).
func (s *Service) searchSessionsViaTurnIndex(
	h *store.Home,
	cfg ConfigV3,
	opts SessionSearchOptions,
	since, until time.Time,
	limit, ctxTurns int,
	policy redact.Policy,
	anchorTime *time.Time,
	allowWriteCache bool,
) (SessionSearchPage, bool, error) {
	page := SessionSearchPage{EntityID: cfg.EntityID, Query: opts.Query, Hits: []SessionSearchHit{}}
	if h == nil || h.SessionsRoot() == nil || opts.SessionID != "" {
		return page, false, nil
	}
	// When active controllers enforce full chain verification on reads, fall back to
	// strict verified session path only if controllers exist and turn_index is absent.
	metaCat, okMeta := loadSessionMetaIfFresh(h, cfg)
	if !okMeta || metaCat == nil || len(metaCat.Sessions) == 0 || metaCat.GovDigest == "" {
		return page, false, nil
	}

	reader, fresh := openFreshTurnIndex(h, cfg.EntityID, metaCat.SessionsDigest, metaCat.GovDigest)
	if !fresh {
		if !allowWriteCache {
			return page, false, nil
		}
		binData, bErr := buildTurnIndexFromDisk(h, cfg, metaCat, metaCat.GovDigest, s.now())
		if bErr != nil {
			// Surface strict verification/corrupt errors immediately (never mask E_SESSION_CORRUPT).
			return page, true, bErr
		}
		trySelfHealDerivedCache(h, cfg, true, func(writeFn func(string, []byte) error) error {
			return writeFn(turnIndexBinFileName, binData)
		})
		var ok2 bool
		reader, ok2 = openFreshTurnIndex(h, cfg.EntityID, metaCat.SessionsDigest, metaCat.GovDigest)
		if !ok2 {
			// In-memory fallback on bytes just built if cache write was skipped (e.g. lock busy).
			var rErr error
			reader, rErr = OpenTurnIndexReaderAt(bytes.NewReader(binData), int64(len(binData)))
			if rErr != nil {
				return page, false, nil
			}
		} else {
			binData = nil
			debug.FreeOSMemory()
		}
	}
	defer reader.Close()

	plan := BuildQueryPlan(opts.Query, nil)
	if plan.EmptyAfterStrip {
		return page, true, nil
	}
	q := ParseSearchQuery(opts.Query)
	if plan.HasContentTargets() && len(plan.Content.Clauses) > 0 {
		q = plan.Content
	}
	preQ := q
	if plan.HasContentTargets() {
		preQ = ExpandQueryForSessionPreselect(plan)
	}
	if len(preQ.Clauses) == 0 {
		return page, true, nil
	}

	// Build query token list compatible with turn_index vocabulary.
	var queryToks []string
	seenTok := map[string]bool{}
	for _, tok := range preQ.AllTokens {
		if !shouldIndexCatalogToken(tok) {
			continue
		}
		if !seenTok[tok] {
			seenTok[tok] = true
			queryToks = append(queryToks, tok)
		}
	}
	if len(queryToks) == 0 {
		queryToks = slices.Clone(preQ.AllTokens)
	}

	filter := TurnDocFilter{RoleMask: -1}
	if opts.Role != "" {
		filter.RoleMask = int8(encodeTurnRole(opts.Role))
	}
	if !since.IsZero() {
		filter.SinceUnix = since.UTC().Unix()
	}
	if !until.IsZero() {
		filter.UntilUnix = until.UTC().Unix()
	}
	var ctrlPubKeys map[string]string
	hasActiveCtrls := len(cfg.ActiveControllers()) > 0
	if hasActiveCtrls {
		// Unsigned session turns remain searchable (matching ParseSessionFileWithOptions);
		// every non-erased pread turn verifies its salted c_i content commitment, and any
		// signed pread turn verifies its SSHSIG signature against controller/known pubkeys below.
		filter.RequireSig = false
		ctrlPubKeys = mergePubKeyMaps(cfg.ControllerPubKeys(), loadControllerPubKeys(h.Root()))
	}

	candPool := max(limit+6, 12)
	if candPool > 48 {
		candPool = 48
	}
	if opts.Scope != "" || opts.Model != "" || opts.Topic != "" || opts.ActorRole != "" || opts.Role != "" || !since.IsZero() || !until.IsZero() {
		candPool = min(160, max(limit*4, 32))
	}

	wandHits, _, qErr := reader.QueryTopK(queryToks, candPool, filter)
	if qErr != nil {
		return page, false, nil
	}
	if len(wandHits) == 0 {
		// If query has spaced substring tokens >= 3 chars that aren't exact tokens (e.g. prefix/infix on small ledgers),
		// allow legacy fallback ONLY on tiny ledgers (< 256 turns).
		if reader.Header.NumDocs < 256 {
			return page, false, nil
		}
		return page, true, nil
	}

	// Group shortlisted turns by FileID so each winning JSONL file is opened AT MOST ONCE!
	type candTurn struct {
		hit     TurnIndexHit
		fileRec TurnFileRec
		turn    SessionTurn
		title   string
		topic   string
	}
	loadAndScoreBatch := func(batch []TurnIndexHit, seenDocs map[uint32]bool) ([]candTurn, []SearchMatch, error) {
		byFile := make(map[uint32][]TurnIndexHit, min(len(batch), 32))
		var fileIDs []uint32
		for _, wh := range batch {
			if seenDocs[wh.DocID] {
				continue
			}
			seenDocs[wh.DocID] = true
			if _, ok := byFile[wh.Rec.FileID]; !ok {
				fileIDs = append(fileIDs, wh.Rec.FileID)
			}
			byFile[wh.Rec.FileID] = append(byFile[wh.Rec.FileID], wh)
		}
		if len(fileIDs) == 0 {
			return nil, nil, nil
		}
		slices.Sort(fileIDs)

		var outLoaded []candTurn
		for _, fid := range fileIDs {
			frec, fErr := reader.ReadFileRec(fid, nil)
			if fErr != nil {
				continue
			}
			if opts.Scope != "" && frec.Scope != "" && !matchesScopeFilter(frec.Scope, opts.Scope) {
				continue
			}
			if opts.Model != "" && len(frec.Models) > 0 {
				mOK := false
				for _, m := range frec.Models {
					if matchesModelFilter(m, opts.Model) {
						mOK = true
						break
					}
				}
				if !mOK {
					continue
				}
			}
			f, oErr := h.SessionsRoot().Open(frec.RelPath)
			if oErr != nil {
				return nil, nil, fmt.Errorf("read candidate session %s: %w", frec.RelPath, oErr)
			}
			telJSONLFilesOpened.Add(1)
			for _, wh := range byFile[fid] {
				if wh.Rec.ByteLen == 0 || wh.Rec.ByteLen > MaxSessionLineBytes+2 {
					continue
				}
				buf := make([]byte, wh.Rec.ByteLen)
				if _, rErr := f.ReadAt(buf, int64(wh.Rec.ByteOffset)); rErr != nil {
					_ = f.Close()
					return nil, nil, fmt.Errorf("pread session %s: %w", frec.RelPath, rErr)
				}
				t, pErr := parseSingleTurnLineFast(bytes.TrimSuffix(buf, []byte{'\r'}), cfg.EntityID, frec.SessionID, int(wh.Rec.TurnSeq))
				if pErr != nil {
					_ = f.Close()
					return nil, nil, pErr
				}
				if hasActiveCtrls && t.Sig != "" {
					pk := ctrlPubKeys[t.Signer]
					if pk == "" {
						_ = f.Close()
						return nil, nil, fail(ErrBadSignature, fmt.Sprintf("missing public key for session turn signer %q", t.Signer))
					}
					if sErr := VerifySSHSIG(t.Sig, []byte(t.ChainHash), SSHSIGNamespaceSession, pk); sErr != nil {
						_ = f.Close()
						return nil, nil, sErr
					}
				}
				if t.Erased {
					continue
				}
				if opts.Role != "" && t.Role != opts.Role {
					continue
				}
				if !matchesRoleFilter(t.ActorRole, opts.ActorRole) || !matchesModelFilter(t.Model, opts.Model) {
					continue
				}
				turnScope := t.Scope
				if turnScope == "" {
					turnScope = frec.Scope
				}
				if !matchesScopeFilter(turnScope, opts.Scope) {
					continue
				}
				turnTopic := t.Topic
				if turnTopic == "" {
					turnTopic = frec.Topic
				}
				if opts.Topic != "" && turnTopic != opts.Topic {
					continue
				}
				ts, _ := time.Parse(time.RFC3339Nano, t.Timestamp)
				if !since.IsZero() && (ts.IsZero() || ts.Before(since)) {
					continue
				}
				if !until.IsZero() && (ts.IsZero() || ts.After(until)) {
					continue
				}
				turnTitle := t.Title
				if turnTitle == "" {
					turnTitle = frec.Title
				}
				outLoaded = append(outLoaded, candTurn{
					hit:     wh,
					fileRec: frec,
					turn:    t,
					title:   turnTitle,
					topic:   turnTopic,
				})
			}
			_ = f.Close()
		}
		if len(outLoaded) == 0 {
			return nil, nil, nil
		}
		docs := make([]SearchDocument, len(outLoaded))
		for i, c := range outLoaded {
			docs[i] = SearchDocument{
				Title:       c.title,
				Topic:       c.topic,
				Tags:        strings.Join(c.turn.Tags, " "),
				Summary:     c.turn.Summary,
				Body:        c.turn.Content,
				ActiveBoost: 1.0,
			}
		}
		var batchScored []SearchMatch
		if plan.HasContentTargets() {
			planScored := ScoreSessionDocsWithPlan(plan, docs)
			bm25Scored := ScoreCorpus(q, docs)
			batchScored = make([]SearchMatch, len(docs))
			for i := range docs {
				pm := planScored[i]
				if pm.Score <= 0 {
					continue
				}
				sc := pm.Score
				terms := pm.MatchedTerms
				if i < len(bm25Scored) && bm25Scored[i].Score > 0 {
					sc += bm25Scored[i].Score
					terms = unique(append(terms, bm25Scored[i].MatchedTerms...))
				}
				batchScored[i] = SearchMatch{
					Score:              math.Round(sc*10000) / 10000,
					MatchedTerms:       terms,
					StructuredVerHit:   pm.StructuredVerHit,
					SatisfiesValueType: pm.SatisfiesValueType,
				}
			}
		} else {
			batchScored = ScoreCorpus(q, docs)
		}
		return outLoaded, batchScored, nil
	}

	seenDocs := make(map[uint32]bool, candPool)
	loaded, scored, lErr := loadAndScoreBatch(wandHits, seenDocs)
	if lErr != nil {
		return page, true, lErr
	}
	passedCount := 0
	for _, m := range scored {
		if m.Score > 0 {
			passedCount++
		}
	}
	// Bounded R4/Q1 backfill: ONLY when the initial O(k) candidate pool was saturated with
	// planned/negated distractors rejected by ScoreSessionDocsWithPlan (passedCount < limit),
	// widen once up to <= 512 total candidates without touching already-inspected turns.
	if passedCount < limit && len(wandHits) >= candPool && plan.HasContentTargets() {
		backfillCap := min(512, max(candPool*16, 256))
		if moreHits, _, mErr := reader.QueryTopK(queryToks, backfillCap, filter); mErr == nil && len(moreHits) > len(wandHits) {
			moreLoaded, moreScored, mlErr := loadAndScoreBatch(moreHits, seenDocs)
			if mlErr != nil {
				return page, true, mlErr
			}
			loaded = append(loaded, moreLoaded...)
			scored = append(scored, moreScored...)
		}
	}
	if len(loaded) == 0 {
		return page, true, nil
	}

	type prelimHit struct {
		idx                int
		score              float64
		matchedTerms       []string
		structuredVerHit   bool
		satisfiesValueType bool
		ts                 time.Time
		sessionID          string
		turnSeq            int
	}
	var prelim []prelimHit
	for i, m := range scored {
		if m.Score <= 0 {
			continue
		}
		score := m.Score
		c := loaded[i]
		ts, _ := time.Parse(time.RFC3339Nano, c.turn.Timestamp)
		if anchorTime != nil && !anchorTime.IsZero() && !ts.IsZero() {
			diff := ts.Sub(*anchorTime)
			if diff < 0 {
				diff = -diff
			}
			switch {
			case diff <= 24*time.Hour:
				score *= 1.25
			case diff <= 7*24*time.Hour:
				score *= 1.10
			case diff <= 30*24*time.Hour:
				score *= 1.05
			}
			score = math.Round(score*10000) / 10000
		}
		prelim = append(prelim, prelimHit{
			idx:                i,
			score:              score,
			matchedTerms:       m.MatchedTerms,
			structuredVerHit:   m.StructuredVerHit,
			satisfiesValueType: m.SatisfiesValueType,
			ts:                 ts,
			sessionID:          c.turn.SessionID,
			turnSeq:            c.turn.TurnSeq,
		})
	}
	preferStructuredValue := plan.Intent == IntentCurrent && (plan.HasGroup("VERSION") || plan.HasGroup("PORT"))
	slices.SortFunc(prelim, func(a, b prelimHit) int {
		if preferStructuredValue {
			if a.satisfiesValueType != b.satisfiesValueType {
				if a.satisfiesValueType {
					return -1
				}
				return 1
			}
			if a.structuredVerHit != b.structuredVerHit {
				if a.structuredVerHit {
					return -1
				}
				return 1
			}
		}
		if a.score != b.score {
			if a.score > b.score {
				return -1
			}
			return 1
		}
		if n := b.ts.Compare(a.ts); n != 0 {
			return n
		}
		if n := strings.Compare(a.sessionID, b.sessionID); n != 0 {
			return n
		}
		return b.turnSeq - a.turnSeq
	})

	page.TotalHits = len(prelim)
	if len(prelim) > limit {
		prelim = prelim[:limit]
	}

	// Materialize final top-limit hits + pread ONLY their ±ctxTurns neighbors!
	// Redact only the bounded snippet/context windows when raw turns are large (>4 KB),
	// keeping full redaction safety while avoiding O(KB_per_turn * regexes) latency spikes.
	hits := make([]SessionSearchHit, 0, len(prelim))
	for _, ph := range prelim {
		c := loaded[ph.idx]
		redTitle := policy.Redact(StripSessionPreviewPreambles(c.title)).Text
		redActor := policy.Redact(c.turn.Actor).Text
		targetSnippet := redactWindowForSnippet(c.turn.Content, q, ph.matchedTerms, 240, policy)
		var ctxSlice []SessionContextTurn
		if ctxTurns > 0 {
			loID := int64(c.hit.DocID) - int64(ctxTurns)
			if loID < 0 {
				loID = 0
			}
			hiID := int64(c.hit.DocID) + int64(ctxTurns)
			if hiID >= int64(reader.Header.NumDocs) {
				hiID = int64(reader.Header.NumDocs) - 1
			}
			f, oErr := h.SessionsRoot().Open(c.fileRec.RelPath)
			if oErr == nil {
				for did := uint32(loID); did <= uint32(hiID); did++ {
					if did == c.hit.DocID {
						ctxSlice = append(ctxSlice, SessionContextTurn{
							TurnSeq:   c.turn.TurnSeq,
							TurnID:    c.turn.TurnID,
							Role:      c.turn.Role,
							Actor:     redActor,
							Agent:     c.turn.Agent,
							ActorRole: c.turn.ActorRole,
							Model:     c.turn.Model,
							Harness:   c.turn.Harness,
							Machine:   c.turn.Machine,
							Voice:     c.turn.Voice,
							Scope:     c.turn.Scope,
							Timestamp: c.turn.Timestamp,
							Content:   redactPrefixForLimit(c.turn.Content, 360, policy),
							IsTarget:  true,
						})
						continue
					}
					nrec, nErr := reader.ReadDocRec(did, nil)
					if nErr != nil || nrec.FileID != c.hit.Rec.FileID || nrec.Flags&turnFlagErased != 0 || nrec.ByteLen == 0 || nrec.ByteLen > MaxSessionLineBytes+2 {
						continue
					}
					buf := make([]byte, nrec.ByteLen)
					if _, rErr := f.ReadAt(buf, int64(nrec.ByteOffset)); rErr != nil {
						continue
					}
					nt, pErr := parseSingleTurnLineFast(bytes.TrimSuffix(buf, []byte{'\r'}), cfg.EntityID, c.fileRec.SessionID, int(nrec.TurnSeq))
					if pErr != nil || nt.Erased {
						continue
					}
					ctxSlice = append(ctxSlice, SessionContextTurn{
						TurnSeq:   nt.TurnSeq,
						TurnID:    nt.TurnID,
						Role:      nt.Role,
						Actor:     policy.Redact(nt.Actor).Text,
						Agent:     nt.Agent,
						ActorRole: nt.ActorRole,
						Model:     nt.Model,
						Harness:   nt.Harness,
						Machine:   nt.Machine,
						Voice:     nt.Voice,
						Scope:     nt.Scope,
						Timestamp: nt.Timestamp,
						Content:   redactPrefixForLimit(nt.Content, 360, policy),
					})
				}
				_ = f.Close()
			}
		}
		hits = append(hits, SessionSearchHit{
			Ref:          c.turn.Ref(),
			SessionID:    c.turn.SessionID,
			TurnSeq:      c.turn.TurnSeq,
			TurnID:       c.turn.TurnID,
			Timestamp:    c.turn.Timestamp,
			Role:         c.turn.Role,
			Actor:        redActor,
			Agent:        c.turn.Agent,
			ActorRole:    c.turn.ActorRole,
			Model:        c.turn.Model,
			Harness:      c.turn.Harness,
			Machine:      c.turn.Machine,
			Voice:        c.turn.Voice,
			Scope:        c.turn.Scope,
			Title:        redTitle,
			Topic:        c.topic,
			Score:        ph.score,
			MatchedTerms: ph.matchedTerms,
			Snippet:      targetSnippet,
			Context:      ctxSlice,
		})
	}
	page.Hits = hits
	return page, true, nil
}

func redactPrefixForLimit(content string, maxBytes int, policy redact.Policy) string {
	if content == "" {
		return ""
	}
	window := content
	headroom := max(maxBytes*4, 1600)
	if len(window) > headroom {
		window = LimitUTF8(window, headroom)
	}
	return LimitUTF8(policy.Redact(window).Text, maxBytes)
}

func redactWindowForSnippet(content string, q SearchQuery, matchedTerms []string, maxBytes int, policy redact.Policy) string {
	content = StripSessionPreviewPreambles(content)
	if content == "" {
		return ""
	}
	if len(content) <= 4096 {
		return ExtractSnippet(policy.Redact(content).Text, q, matchedTerms, maxBytes)
	}
	low := strings.ToLower(content)
	pos := -1
	for _, mt := range matchedTerms {
		t := strings.ToLower(strings.TrimSpace(mt))
		if t == "" {
			continue
		}
		if idx := strings.Index(low, t); idx >= 0 && (pos < 0 || idx < pos) {
			pos = idx
		}
	}
	if pos < 0 {
		for _, qt := range q.AllTokens {
			t := strings.ToLower(strings.TrimSpace(qt))
			if t == "" {
				continue
			}
			if idx := strings.Index(low, t); idx >= 0 && (pos < 0 || idx < pos) {
				pos = idx
			}
		}
	}
	if pos < 0 {
		pos = 0
	}
	start := max(0, pos-1024)
	end := min(len(content), pos+1400)
	for start > 0 && start < len(content) && !utf8.RuneStart(content[start]) {
		start--
	}
	for end < len(content) && !utf8.RuneStart(content[end]) {
		end++
	}
	redactedWin := policy.Redact(content[start:end]).Text
	return ExtractSnippet(redactedWin, q, matchedTerms, maxBytes)
}
