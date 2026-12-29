//go:build dev

package main

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/timedgate/timedgate/services/connector/internal/vault"
)

type envFallbackVault struct{}

func (envFallbackVault) Fetch(_ context.Context, _ string) (*vault.TargetCredential, error) {
	u := envOr("TARGET_USER", "spikeuser")
	p := envOr("TARGET_PASS", "SpikeSecret!2026")
	return &vault.TargetCredential{Username: []byte(u), Password: []byte(p)}, nil
}

func registerDevVaultFallback(providers map[string]vault.Provider, relayAddr string) error {
	if os.Getenv("TG_DEV_VAULT_FALLBACK") != "1" {
		return nil
	}
	if strings.Contains(strings.ToLower(relayAddr), "timedgate.com") {
		return errors.New("TG_DEV_VAULT_FALLBACK=1 is forbidden when connected to production timedgate.com relay")
	}
	providers["aws-sm"] = envFallbackVault{}
	providers["mock-vault"] = envFallbackVault{}
	return nil
}
