//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// lockKnownHostsFile acquires an exclusive cross-process advisory lock on lockPath
// so concurrent `tg ssh` invocations cannot race on known_hosts.json TOFU updates.
func lockKnownHostsFile(lockPath string) (func(), error) {
	if err := ensurePrivateDir(filepath.Dir(lockPath)); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
