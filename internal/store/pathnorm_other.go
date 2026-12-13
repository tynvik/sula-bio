//go:build !darwin && !windows

package store

func canonicalOSPath(p string) string { return p }
