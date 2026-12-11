//go:build faultinject

package store

// SetFaultHook installs a publication fault hook. It exists only in
// faultinject test builds; production binaries cannot reach it.
func (h *Home) SetFaultHook(f func(step string) error) { h.fault = f }
