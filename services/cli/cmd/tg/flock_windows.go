//go:build windows

package main

import "path/filepath"

// lockKnownHostsFile is a safe fallback on Windows where BSD flock(2) is unavailable;
// in-process concurrency remains serialized by knownHostsMu and writes remain atomic.
func lockKnownHostsFile(lockPath string) (func(), error) {
	if err := ensurePrivateDir(filepath.Dir(lockPath)); err != nil {
		return nil, err
	}
	return func() {}, nil
}
