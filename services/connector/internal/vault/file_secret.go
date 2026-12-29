package vault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// FileSecretProvider reads target credentials from customer-mounted local VPC secret files
// (Kubernetes Secrets, Docker Secrets, systemd LoadCredential, or GCP/on-prem secret syncs)
// strictly confined inside BaseDir (default /run/secrets/timedgate) via os.OpenRoot to
// eliminate symlink/intermediate-dir TOCTOU while supporting Kubernetes ..data symlinks.
// Zero secrets ever leave the customer's VPC or touch TimedGate cloud.
type FileSecretProvider struct {
	BaseDir       string
	AllowedPrefix string // Optional custom prefix (defaults to "timedgate/")
}

func (p *FileSecretProvider) Fetch(_ context.Context, rest string) (*TargetCredential, error) {
	base := p.BaseDir
	if base == "" {
		base = "/run/secrets/timedgate"
	}
	prefix := p.AllowedPrefix
	if prefix == "" {
		prefix = "timedgate/"
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	trimmed := strings.TrimSpace(rest)
	if !strings.HasPrefix(trimmed, prefix) {
		return nil, fmt.Errorf("file-secret %q violates required prefix %q", rest, prefix)
	}
	name := strings.TrimPrefix(trimmed, prefix)
	if name == "" || name == "." || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("invalid file-secret name %q (must be a single filename under %s)", rest, base)
	}
	cleanBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return nil, fmt.Errorf("resolve secret BaseDir %s: %w", base, err)
	}
	root, err := os.OpenRoot(cleanBase)
	if err != nil {
		return nil, fmt.Errorf("open secret root %s: %w", cleanBase, err)
	}
	defer root.Close()

	// os.Root confines symlink resolution strictly inside cleanBase (openat2 RESOLVE_IN_ROOT on Linux),
	// preventing intermediate-dir TOCTOU and symlink escape while allowing in-root Kubernetes ..data symlinks.
	// O_NONBLOCK ensures a FIFO cannot hang the Connector before IsRegular() rejects it.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open VPC secret %s: %w", name, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("VPC secret %s is not a regular file", name)
	}

	const maxSecretBytes = 64 * 1024
	raw, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) > maxSecretBytes {
		return nil, errors.New("file-secret exceeds maximum size (64 KiB)")
	}

	cred, err := parseSecretJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("file-secret must be JSON with username and password or private_key: %w", err)
	}
	if len(cred.Password) == 0 && len(cred.PrivateKey) == 0 {
		cred.Zeroize()
		return nil, errors.New("file-secret missing required password or private_key")
	}
	return cred, nil
}
