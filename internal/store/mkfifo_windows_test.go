//go:build windows

package store

import "errors"

var errTestFIFOUnsupported = errors.New("fifo unsupported on windows")

func makeTestFIFO(_ string, _ uint32) error {
	return errTestFIFOUnsupported
}

func setTestUmask(_ int) int {
	return 0
}
