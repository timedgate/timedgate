//go:build !dev

package main

import (
	"errors"
	"os"

	"github.com/timedgate/timedgate/services/connector/internal/vault"
)

func registerDevVaultFallback(_ map[string]vault.Provider, _ string) error {
	if os.Getenv("TG_DEV_VAULT_FALLBACK") == "1" {
		return errors.New("TG_DEV_VAULT_FALLBACK=1 is disabled in production builds (rebuild with -tags dev for local testing)")
	}
	return nil
}
