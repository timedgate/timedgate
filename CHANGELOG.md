# Changelog

All notable changes to the TimedGate Open Edge (`tg` CLI, VPC Connector, cryptographic verification packages, Helm chart, and Terraform provider) are documented here.

## [v1.3.0] - 2026-12

- **Open-Source Edge Release (`Apache-2.0`):** Published `pkg/e2ee`, `pkg/grant`, `pkg/awsauth`, `services/cli` (`tg`), `services/connector`, Production Helm Chart (`1.3.0`), and Terraform Provider (`1.3.0`) under `github.com/timedgate/timedgate`.
- **Sponsored AI Agent MCP Server (`tg mcp`):** Added human-sponsored `tg_agt_*` token support (`<=60m` TTL, sponsor `session_epoch` cascade revocation, forced read-only SQL, forced IPS auto-kill) with local workstation PII/PEM/secret scrubbing (`services/cli/cmd/tg/mcp_scrub.go`) and `mvdan.cc/sh/v3` diagnostic shell allowlists.
- **`guacd` 1.6.0 Upgrade (`CVE-2024-35164`):** Upgraded digest-pinned `guacamole/guacd` from `1.5.5` to `1.6.0@sha256:8974eaa9ba32f713daf311e7cc8cd7e4cdfba1edea39eed75524e78ef4b08f4f` across Docker Compose, Helm Chart `1.3.0`, and `connector doctor` checks.
- **Terraform Provider Registry v1 (`1.3.0`):** Native Terraform Registry Protocol v1 support (`source = "timedgate.com/timedgate/timedgate"`, `version = "~> 1.3.0"`) with RSA-4096 OpenPGP detached signature verification.
- **POSIX SHA-256 CLI Installer:** Added [`scripts/install.sh`](./scripts/install.sh) (`https://timedgate.com/install.sh`) with fail-closed SHA-256 checksum verification before execution.

## [v1.2.1] - 2026-12

- **Zero-Egress AI Auditor Compliance Mode:** Support for organization-wide Zero-Egress mode ensuring zero session recording bytes leave customer-owned BYO S3 Object Lock buckets.
- **Production Kubernetes Helm Chart:** Active/Active StatefulSet with isolated internal `guacd` NetworkPolicy, PodDisruptionBudgets, and Day-23 mTLS certificate auto-rotation.
- **Multi-Arch Cosign Release:** Published multi-arch (`linux/amd64`, `linux/arm64`) distroless Connector image signed via Sigstore Cosign + Rekor.

## [v1.2.0] - 2026-12

- **Blind-Relay End-to-End Encryption (`pkg/e2ee`):** Ephemeral X25519 ECDH + HKDF-SHA256 + Ed25519-authenticated ChaCha20-Poly1305 stream encryption between `tg` CLI (`tg db` / `tg mcp`) and VPC Connector, alongside SSHv2 end-to-end encryption with pinned/TOFU Ed25519 host keys on `tg ssh`.
- **POSIX/Bash AST Shell Parser (`services/connector/internal/livewatch`):** Replaced regex command inspection with `mvdan.cc/sh/v3/syntax` AST traversal (`<5ms` evaluation).
- **6 External Vault Adapters (`services/connector/internal/vault`):** AWS Secrets Manager, HashiCorp Vault KV v1/v2, GCP Secret Manager, Azure Key Vault, 1Password Connect, and Kubernetes/Docker file secrets.

## [v1.1.0] - 2026-12

- **M-of-N Quorum Grant Verifier (`pkg/grant`):** Independent in-VPC verification of distinct approver signatures across FIDO2 WebAuthn ES256 passkeys, Customer IdP OIDC JWTs, and BYO Ed25519 keys.
- **PostgreSQL v3 Extended-Query Firewall (`services/connector/internal/pgproxy`):** Wire-level read-only enforcement across `SimpleQuery` and Extended Query (`Parse`/`Bind`) protocols.
- **AWS EC2 & RDS Tag Auto-Discovery (`services/connector/internal/discovery`):** Agentless in-VPC target discovery via AWS tags.

## [v1.0.0] - 2026-11

- Initial GA of outbound-only TCP `:443` mTLS 1.3 VPC Connector, Ephemeral OpenSSH User CA (`services/connector/internal/sshca`), Guacamole Paste-In DLP filter (`services/connector/internal/guacfilter`), and `tg` CLI.
