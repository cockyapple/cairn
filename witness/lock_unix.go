//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package witness

import (
	"os"
	"syscall"
)

// lockState takes an exclusive advisory lock on path for the duration of one
// cycle, so two processes sharing a key and a state file cannot each sign a
// checkpoint the other has not seen. The returned func releases it.
func lockState(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
