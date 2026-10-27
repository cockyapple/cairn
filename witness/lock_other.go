//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package witness

// lockState does nothing on this platform: run one witness process per key and state file.
func lockState(string) (func(), error) { return func() {}, nil }
