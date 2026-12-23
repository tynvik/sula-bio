package bio

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/tynvik/sula-bio/internal/store"
)

const (
	stateRootDomainPrefix      = "sula-bio/state-root/v1\x00"
	stateRootMaxFullClassBytes = 8 << 20 // 8 MiB limit for mode-1 classes (2, 3, 4, 6)
	stateRootJournalHeadBytes  = 4 << 10
	stateRootJournalTailBytes  = 64 << 10
)

// StateRoot is the mtime-free, filesystem-agnostic cryptographic digest of a
// ledger's entry listing and governance/laws/journal state.
type StateRoot [32]byte

// LedgerListing holds the byte-sorted canonical entry relative paths ("hex2/name")
// corresponding 1:1 to SBWS01 Row.file_idx.
type LedgerListing struct {
	Files []string
}

type stateRootRecord struct {
	name   string
	mode   uint8
	size   uint64
	digest [32]byte
}

func writeStateRootClass(h io.Writer, tag uint8, recs []stateRootRecord) {
	slices.SortFunc(recs, func(a, b stateRootRecord) int {
		return strings.Compare(a.name, b.name)
	})
	var hdr [5]byte
	hdr[0] = tag
	binary.LittleEndian.PutUint32(hdr[1:5], uint32(len(recs)))
	_, _ = h.Write(hdr[:])
	var lenBuf [2]byte
	var sizeBuf [8]byte
	for _, r := range recs {
		nameBytes := []byte(r.name)
		if len(nameBytes) > 0xFFFF {
			nameBytes = nameBytes[:0xFFFF]
		}
		binary.LittleEndian.PutUint16(lenBuf[:], uint16(len(nameBytes)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(nameBytes)
		_, _ = h.Write([]byte{r.mode})
		binary.LittleEndian.PutUint64(sizeBuf[:], r.size)
		_, _ = h.Write(sizeBuf[:])
		_, _ = h.Write(r.digest[:])
	}
}

func collectMode1Dir(ctx context.Context, root *os.Root, dirRel, namePrefix string, maxBytes int64) ([]stateRootRecord, bool, error) {
	if root == nil {
		return nil, true, nil
	}
	if _, err := root.Lstat(dirRel); err != nil {
		if os.IsNotExist(err) {
			return nil, true, nil
		}
		return nil, false, err
	}
	var recs []stateRootRecord
	var totalBytes int64
	cacheable := true

	var walk func(rel string) error
	walk = func(rel string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := root.Open(rel)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		items, rErr := f.ReadDir(-1)
		_ = f.Close()
		if rErr != nil {
			return rErr
		}
		slices.SortFunc(items, func(a, b fs.DirEntry) int {
			return strings.Compare(a.Name(), b.Name())
		})
		for _, it := range items {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := it.Name()
			if store.ClassifyEntryName(name) != store.EntryNormal {
				continue
			}
			child := path.Join(rel, name)
			st, sErr := root.Lstat(child)
			if sErr != nil {
				return sErr
			}
			if st.Mode()&os.ModeSymlink != 0 {
				return fail(ErrFSUnsafe, fmt.Sprintf("symlink forbidden under %s: %s", dirRel, child))
			}
			if st.IsDir() {
				if err := walk(child); err != nil {
					return err
				}
				continue
			}
			if !st.Mode().IsRegular() {
				continue
			}
			totalBytes += st.Size()
			if totalBytes > maxBytes {
				cacheable = false
				return nil
			}
			raw, rdErr := store.ReadRegularBounded(root, child, maxBytes)
			if rdErr != nil {
				return rdErr
			}
			sum := sha256.Sum256(raw)
			recs = append(recs, stateRootRecord{
				name:   namePrefix + child,
				mode:   1,
				size:   uint64(len(raw)),
				digest: sum,
			})
		}
		return nil
	}
	if err := walk(dirRel); err != nil {
		return nil, false, err
	}
	return recs, cacheable, nil
}

func hashFileHeadTail(root *os.Root, rel string) (uint64, [32]byte, error) {
	f, st, err := store.OpenRegularPinned(root, rel)
	if err != nil {
		return 0, [32]byte{}, err
	}
	defer f.Close()
	sz := st.Size()
	h := sha256.New()
	if sz <= stateRootJournalHeadBytes+stateRootJournalTailBytes {
		if _, err := io.Copy(h, io.LimitReader(f, sz)); err != nil {
			return 0, [32]byte{}, err
		}
	} else {
		head := make([]byte, stateRootJournalHeadBytes)
		if _, err := io.ReadFull(f, head); err != nil {
			return 0, [32]byte{}, err
		}
		tail := make([]byte, stateRootJournalTailBytes)
		if _, err := f.ReadAt(tail, sz-stateRootJournalTailBytes); err != nil {
			return 0, [32]byte{}, err
		}
		_, _ = h.Write(head)
		_, _ = h.Write(tail)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return uint64(sz), out, nil
}

// ComputeStateRoot computes the mtime-free SBWS01 state_root and byte-sorted
// canonical entry listing across tags 1..6. Returns cacheable=false when any
// mode-1 governance/laws class exceeds 8 MiB (caller falls back to cold scan).
//
// R13: Tag 1 shares IsCanonicalEntryFilename with EnumerateEntries so OS
// parasites (._*, .DS_Store) and sync conflict copies never disturb state_root.
func ComputeStateRoot(ctx context.Context, h *store.Home, cfg ConfigV3) (StateRoot, *LedgerListing, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return StateRoot{}, nil, false, err
	}
	if h == nil || h.Root() == nil {
		return StateRoot{}, nil, false, fail(ErrInvalidRequest, "home root is required for ComputeStateRoot")
	}
	root := h.Root()
	cacheable := true

	// Tag 1: entries/ (mode 0: canonical filenames only, zero mtime, reject symlinks).
	// Shards are scanned in parallel across bounded workers for sub-20ms 7k-entry latency.
	var tag1 []stateRootRecord
	var files []string
	if _, err := root.Lstat("entries"); err == nil {
		ef, oErr := root.Open("entries")
		if oErr != nil {
			return StateRoot{}, nil, false, oErr
		}
		shards, rErr := ef.ReadDir(-1)
		_ = ef.Close()
		if rErr != nil {
			return StateRoot{}, nil, false, rErr
		}
		var validShards []fs.DirEntry
		for _, sd := range shards {
			sname := sd.Name()
			if len(sname) != 2 || store.ClassifyEntryName(sname) != store.EntryNormal || !shardName.MatchString(sname) {
				continue
			}
			validShards = append(validShards, sd)
		}
		slices.SortFunc(validShards, func(a, b fs.DirEntry) int {
			return strings.Compare(a.Name(), b.Name())
		})

		perShard := make([][]string, len(validShards))
		shardErrs := make([]error, len(validShards))
		scanShard := func(pos int) {
			if err := ctx.Err(); err != nil {
				shardErrs[pos] = err
				return
			}
			sd := validShards[pos]
			sname := sd.Name()
			shardRel := path.Join("entries", sname)
			if sd.Type()&fs.ModeSymlink != 0 || sd.Type() == fs.ModeIrregular {
				st, sErr := root.Lstat(shardRel)
				if sErr != nil {
					shardErrs[pos] = sErr
					return
				}
				if st.Mode()&os.ModeSymlink != 0 {
					shardErrs[pos] = fail(ErrFSUnsafe, "symlink forbidden in entries shard: "+shardRel)
					return
				}
				if !st.IsDir() {
					return
				}
			} else if !sd.IsDir() {
				return
			}
			sf, soErr := root.Open(shardRel)
			if soErr != nil {
				shardErrs[pos] = soErr
				return
			}
			items, srErr := sf.ReadDir(-1)
			_ = sf.Close()
			if srErr != nil {
				shardErrs[pos] = srErr
				return
			}
			local := make([]string, 0, len(items))
			for _, it := range items {
				name := it.Name()
				if !IsCanonicalEntryFilename(sname, name) {
					continue
				}
				if it.Type()&fs.ModeSymlink != 0 {
					shardErrs[pos] = fail(ErrFSUnsafe, "symlink forbidden in entries: "+path.Join(shardRel, name))
					return
				}
				if it.Type() == fs.ModeIrregular {
					rel := path.Join(shardRel, name)
					st, sErr := root.Lstat(rel)
					if sErr != nil {
						shardErrs[pos] = sErr
						return
					}
					if st.Mode()&os.ModeSymlink != 0 {
						shardErrs[pos] = fail(ErrFSUnsafe, "symlink forbidden in entries: "+rel)
						return
					}
					if !st.Mode().IsRegular() {
						continue
					}
				} else if !it.Type().IsRegular() {
					continue
				}
				local = append(local, sname+"/"+name)
			}
			slices.Sort(local)
			perShard[pos] = local
		}

		workers := min(8, max(1, runtime.GOMAXPROCS(0)), max(1, len(validShards)))
		if workers <= 1 || len(validShards) < 8 {
			for i := range validShards {
				scanShard(i)
				if shardErrs[i] != nil {
					return StateRoot{}, nil, false, shardErrs[i]
				}
			}
		} else {
			jobs := make(chan int, len(validShards))
			for i := range validShards {
				jobs <- i
			}
			close(jobs)
			var panicMu sync.Mutex
			var panicErr error
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer func() {
						if r := recover(); r != nil {
							panicMu.Lock()
							if panicErr == nil {
								panicErr = fail(ErrInternal, fmt.Sprintf("ComputeStateRoot shard worker panicked: %v", r))
							}
							panicMu.Unlock()
						}
					}()
					for pos := range jobs {
						scanShard(pos)
					}
				}()
			}
			wg.Wait()
			if panicErr != nil {
				return StateRoot{}, nil, false, panicErr
			}
			for _, sErr := range shardErrs {
				if sErr != nil {
					return StateRoot{}, nil, false, sErr
				}
			}
		}

		totalFiles := 0
		for _, s := range perShard {
			totalFiles += len(s)
		}
		files = make([]string, 0, totalFiles)
		tag1 = make([]stateRootRecord, 0, totalFiles)
		for _, s := range perShard {
			for _, short := range s {
				files = append(files, short)
				tag1 = append(tag1, stateRootRecord{name: short, mode: 0})
			}
		}
	}

	// Tag 2: laws/ (mode 1)
	tag2, ok2, err := collectMode1Dir(ctx, root, "laws", "", stateRootMaxFullClassBytes)
	if err != nil {
		return StateRoot{}, nil, false, err
	}
	if !ok2 {
		cacheable = false
	}

	// Tag 3: erasures/ across BOTH Root and PrivateRoot (mode 1)
	tag3Root, ok3a, err := collectMode1Dir(ctx, root, "erasures", "root:", stateRootMaxFullClassBytes)
	if err != nil {
		return StateRoot{}, nil, false, err
	}
	tag3Priv, ok3b, err := collectMode1Dir(ctx, h.PrivateRoot(), "erasures", "priv:", stateRootMaxFullClassBytes)
	if err != nil {
		return StateRoot{}, nil, false, err
	}
	tag3 := append(tag3Root, tag3Priv...)
	if !ok3a || !ok3b {
		cacheable = false
	}

	// Tag 4: controllers/ (mode 1)
	tag4, ok4, err := collectMode1Dir(ctx, root, "controllers", "", stateRootMaxFullClassBytes)
	if err != nil {
		return StateRoot{}, nil, false, err
	}
	if !ok4 {
		cacheable = false
	}

	// Tag 5: journal/ (mode 2: size + head 4 KiB + tail 64 KiB).
	// Never swallow journal I/O errors into a cacheable root.
	var tag5 []stateRootRecord
	if _, jStatErr := root.Lstat("journal"); jStatErr == nil {
		jf, joErr := root.Open("journal")
		if joErr != nil {
			return StateRoot{}, nil, false, joErr
		}
		jItems, jrErr := jf.ReadDir(-1)
		_ = jf.Close()
		if jrErr != nil {
			return StateRoot{}, nil, false, jrErr
		}
		for _, it := range jItems {
			if err := ctx.Err(); err != nil {
				return StateRoot{}, nil, false, err
			}
			name := it.Name()
			if store.ClassifyEntryName(name) != store.EntryNormal {
				continue
			}
			rel := path.Join("journal", name)
			st, sErr := root.Lstat(rel)
			if sErr != nil {
				return StateRoot{}, nil, false, sErr
			}
			if st.Mode()&os.ModeSymlink != 0 {
				return StateRoot{}, nil, false, fail(ErrFSUnsafe, "symlink forbidden in journal: "+rel)
			}
			if !st.Mode().IsRegular() {
				continue
			}
			sz, dig, hErr := hashFileHeadTail(root, rel)
			if hErr != nil {
				return StateRoot{}, nil, false, hErr
			}
			tag5 = append(tag5, stateRootRecord{name: rel, mode: 2, size: sz, digest: dig})
		}
	} else if !os.IsNotExist(jStatErr) {
		return StateRoot{}, nil, false, jStatErr
	}

	// Tag 6: FORMAT, bio.json, entryGovDigest string (mode 1)
	var tag6 []stateRootRecord
	var tag6Bytes int64
	for _, fn := range []string{"FORMAT", "bio.json"} {
		if _, err := root.Lstat(fn); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return StateRoot{}, nil, false, err
		}
		raw, rErr := store.ReadRegularBounded(root, fn, stateRootMaxFullClassBytes)
		if rErr != nil {
			return StateRoot{}, nil, false, rErr
		}
		tag6Bytes += int64(len(raw))
		if tag6Bytes > stateRootMaxFullClassBytes {
			cacheable = false
		}
		tag6 = append(tag6, stateRootRecord{name: fn, mode: 1, size: uint64(len(raw)), digest: sha256.Sum256(raw)})
	}
	govDig, _, gErr := entryGovDigest(h, cfg)
	if gErr != nil {
		return StateRoot{}, nil, false, gErr
	}
	tag6 = append(tag6, stateRootRecord{
		name:   "@gov_digest",
		mode:   1,
		size:   uint64(len(govDig)),
		digest: sha256.Sum256([]byte(govDig)),
	})

	hasher := sha256.New()
	_, _ = hasher.Write([]byte(stateRootDomainPrefix))
	writeStateRootClass(hasher, 1, tag1)
	writeStateRootClass(hasher, 2, tag2)
	writeStateRootClass(hasher, 3, tag3)
	writeStateRootClass(hasher, 4, tag4)
	writeStateRootClass(hasher, 5, tag5)
	writeStateRootClass(hasher, 6, tag6)

	var out StateRoot
	copy(out[:], hasher.Sum(nil))
	return out, &LedgerListing{Files: files}, cacheable, nil
}
