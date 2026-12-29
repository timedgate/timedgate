//go:build windows

package main

import "golang.org/x/crypto/ssh"

func watchWindowResize(fd int, sess *ssh.Session) func() {
	return func() {}
}
