package store

import "sync/atomic"

var rootWriteCount atomic.Uint64

// WriteCount returns the total number of store write operations performed
// (atomic writes, transactions, derived/cache file writes, directory creation).
// Used by Standard 1.0 Read-Path Zero-Write verification tests (SPEC-1.0 §7.3).
func WriteCount() uint64 {
	return rootWriteCount.Load()
}

func recordWrite() {
	rootWriteCount.Add(1)
}
