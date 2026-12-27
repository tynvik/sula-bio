package main

import (
	"runtime/debug"
	"testing"
)

func TestApplyDefaultMCPMemoryLimit(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(prev)

	t.Run("sets 512 MiB when GOMEMLIMIT unset", func(t *testing.T) {
		t.Setenv("GOMEMLIMIT", "")
		got := applyDefaultMCPMemoryLimit()
		if got != defaultMCPMemoryLimitBytes {
			t.Fatalf("got %d, want %d", got, defaultMCPMemoryLimitBytes)
		}
		if cur := debug.SetMemoryLimit(-1); cur != defaultMCPMemoryLimitBytes {
			t.Fatalf("runtime limit=%d, want %d", cur, defaultMCPMemoryLimitBytes)
		}
	})

	t.Run("respects explicit GOMEMLIMIT env", func(t *testing.T) {
		debug.SetMemoryLimit(1 << 30)
		t.Setenv("GOMEMLIMIT", "1GiB")
		got := applyDefaultMCPMemoryLimit()
		if got != -1 {
			t.Fatalf("got %d, want -1 when GOMEMLIMIT is set", got)
		}
		if cur := debug.SetMemoryLimit(-1); cur != 1<<30 {
			t.Fatalf("runtime limit was overwritten to %d", cur)
		}
	})
}
