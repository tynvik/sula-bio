//go:build windows

package observe

import "errors"

func makeTestFIFO(_ string, _ uint32) error {
	return errors.New("fifo unsupported on windows")
}
