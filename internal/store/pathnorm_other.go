//go:build !darwin

package store

func canonicalOSPath(p string) string { return p }
