# TimedGate Open Edge (`tg` CLI, VPC Connector & IaC)

[![CI](https://github.com/timedgate/timedgate/actions/workflows/ci.yml/badge.svg)](https://github.com/timedgate/timedgate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/timedgate/timedgate.svg)](https://pkg.go.dev/github.com/timedgate/timedgate)

This repository contains the Apache-2.0 open-source edge components of [TimedGate](https://timedgate.com): every piece of Go code and infrastructure configuration that runs on an engineer's workstation or inside a customer's private VPC.

Security teams should never have to take a vendor's word about a binary that touches production databases, SSH CAs, or AWS Secrets Manager. Every line of code that runs in your environment is in this repository and builds reproducibly from source.

## Split-Plane Architecture: What Is Open vs. Hosted

TimedGate uses a split-plane model similar to Tailscale:

| Component | Location | License | Purpose |
| :--- | :--- | :--- | :--- |
| `services/cli/cmd/tg` | Developer / DBA workstation | Apache-2.0 (this repo) | `tg` CLI (`tg ssh`, `tg db` loopback Postgres proxy, `tg mcp` local AI agent MCP server with PII scrubbing) |
| `services/connector` | Customer private VPC | Apache-2.0 (this repo) | Outbound-only TCP `:443` mTLS 1.3 Connector, Ephemeral OpenSSH User CA, 6 Vault adapters, L7 Postgres wire firewall, POSIX AST shell IPS, Guacamole DLP filter, WORM S3 uploader |
| `pkg/e2ee` & `pkg/grant` | Workstation & VPC | Apache-2.0 (this repo) | X25519 + HKDF-SHA256 + ChaCha20-Poly1305 blind-relay framing and independent Ed25519 / WebAuthn ES256 / OIDC JWKS / M-of-N Quorum grant verification |
| `infra/` | Customer IaC | Apache-2.0 (this repo) | Production Kubernetes Helm chart (`v1.3.0`), hardened Docker Compose kit (`guacd:1.6.0`), Terraform Provider (`v1.3.0`), and BYO AWS S3 Object Lock CloudFormation |
| TimedGate Control Plane & Stateless Relay | `api.timedgate.com` / `tunnel-east.timedgate.com` | Proprietary SaaS | Multi-tenant policy engine, 2-person Quorum workflow, Okta/Entra/Google SSO & SCIM 2.0 revocation, stateless HTML5 browser SSH/RDP relay, AI Session Auditor, and Vanta/Drata/Sprinto GRC evidence sync |

## Security Properties You Can Verify in This Repo

1. **Zero cloud credential custody (`0 bytes`):** Target passwords and SSH keys are fetched in memory inside your VPC from AWS Secrets Manager, HashiCorp Vault KV v1/v2, GCP Secret Manager, Azure Key Vault, 1Password Connect, or Kubernetes Secrets ([`services/connector/internal/vault/`](./services/connector/internal/vault/)), or minted per session via an in-VPC Ephemeral OpenSSH User CA ([`services/connector/internal/sshca/`](./services/connector/internal/sshca/)).
2. **Workstation-to-VPC End-to-End Encryption (Blind Relay):** `tg ssh` runs SSH end-to-end with host-key pinning. `tg db` and `tg mcp` establish an ephemeral X25519 + HKDF-SHA256 + Ed25519-authenticated ChaCha20-Poly1305 tunnel directly between `tg` and your VPC Connector ([`pkg/e2ee/e2ee.go`](./pkg/e2ee/e2ee.go)). Neither Cloudflare nor TimedGate's Relay can decrypt SQL queries, returned rows, or CLI input. (Zero-install browser SSH/RDP sessions render HTML5 frames in RAM at the stateless Relay without holding target credentials).
3. **Independent in-VPC grant signature verification:** Even if TimedGate Cloud were compromised, your Connector verifies Customer IdP OIDC JWTs, FIDO2 WebAuthn P-256 passkey assertions, BYO Ed25519 keys, and M-of-N distinct quorum signatures locally before dialing any target ([`pkg/grant/`](./pkg/grant/)).
4. **PostgreSQL v3 wire-protocol read-only firewall:** Inspects both `SimpleQuery` and Extended Query (`Parse`/`Bind`) messages at the wire protocol level, enforcing read-only transactions and blocking DDL/DML mutations, `COPY TO PROGRAM`, and administrative/filesystem functions ([`services/connector/internal/pgproxy/`](./services/connector/internal/pgproxy/)).
5. **POSIX/Bash AST live command IPS & RDP clipboard DLP:** Parses shell input into a full syntax tree via `mvdan.cc/sh/v3/syntax` in under 5ms to catch subshells, pipes, and encoded exfiltration ([`services/connector/internal/livewatch/`](./services/connector/internal/livewatch/)), alongside Guacamole wire-level Paste-In Only clipboard and file-transfer blocking ([`services/connector/internal/guacfilter/`](./services/connector/internal/guacfilter/)).
6. **Sponsored AI Agent MCP proxy (`tg mcp`):** Runs locally over `stdio` for Claude Code, Cursor, and incident bots using human-sponsored `tg_agt_*` tokens (`<=60m` max TTL, forced read-only SQL), scrubbing PEM keys, bearer tokens, AWS keys, and PII on the workstation before output reaches the LLM ([`services/cli/cmd/tg/mcp.go`](./services/cli/cmd/tg/mcp.go), [`mcp_scrub.go`](./services/cli/cmd/tg/mcp_scrub.go)).

## Install or Build `tg` CLI (`v1.3.0`)

### Option 1: Build directly from Go source (Go 1.26+)

```bash
go install github.com/timedgate/timedgate/services/cli/cmd/tg@v1.3.0
tg --version
```

### Option 2: SHA-256 verified installer (macOS & Linux, `amd64` / `arm64`)

```bash
curl -fsSL https://timedgate.com/install.sh | sh
```

You can inspect the installer at [`scripts/install.sh`](./scripts/install.sh) and checksums at `https://timedgate.com/downloads/tg-SHA256SUMS.txt`.

## Claude Code & Cursor MCP Server (`tg mcp`)

Add `tg mcp` to your Claude Code (`~/.claude.json`), Cursor (`~/.cursor/mcp.json`), or Claude Desktop configuration to give AI coding agents time-boxed, wire-enforced read-only PostgreSQL (`timedgate_query_postgres`) and `mvdan.cc/sh` AST-verified SSH diagnostic tools (`timedgate_exec_ssh_diagnostic`) with local workstation PII/secret scrubbing:

```json
{
  "mcpServers": {
    "timedgate": {
      "command": "tg",
      "args": ["mcp"],
      "env": {
        "TG_TOKEN": "tg_agt_your_sponsored_agent_token"
      }
    }
  }
}
```

Exposed MCP tools: `timedgate_list_targets`, `timedgate_request_access`, `timedgate_query_postgres`, and `timedgate_exec_ssh_diagnostic`.

## Build or Deploy the VPC Connector

### Build the distroless Connector container from source

```bash
docker build -f services/connector/Dockerfile -t timedgate-connector:local .
```

### Verify the official multi-arch image with Sigstore Cosign

```bash
cosign verify --key infra/cosign.pub \
  public.ecr.aws/y8q5z3n9/timedgate-connector@sha256:210832ee09a552abeebd2f807d000faadc298655b5544b8a8b834e36900c6c2b
```

### Deploy via Helm (`v1.3.0`), Docker Compose, or Terraform

- **Kubernetes Helm Chart:** [`infra/charts/timedgate-connector`](./infra/charts/timedgate-connector) (also hosted at `https://timedgate.com/downloads/timedgate-connector-1.3.0.tgz`)
- **Hardened Docker Compose (`guacd:1.6.0`, isolated internal bridge):** [`infra/connector/docker-compose.customer.yml`](./infra/connector/docker-compose.customer.yml)
- **Terraform Provider (`timedgate.com/timedgate/timedgate` `~> 1.3.0`):** [`infra/terraform-provider-timedgate`](./infra/terraform-provider-timedgate)
- **BYO AWS S3 Object Lock (WORM) CloudFormation:** [`infra/aws-byo-onboarding.yaml`](./infra/aws-byo-onboarding.yaml)

## Run the Test & Fuzz Suite Locally

```bash
# Run all unit, cryptographic, wire-protocol, and AST red-team tests with the Go race detector
go test -race ./pkg/... ./services/...

# Run Terraform provider unit & protocol v6 acceptance tests
(cd infra/terraform-provider-timedgate && go test ./...)

# Run fuzzers against untrusted wire/shell/grant/MCP parsers
go test -run=^$ -fuzz=^Fuzz -fuzztime=10s ./pkg/grant
go test -run=^$ -fuzz=^Fuzz -fuzztime=10s ./services/cli/cmd/tg
go test -run=^$ -fuzz=^Fuzz -fuzztime=10s ./services/connector/internal/pgproxy
go test -run=^$ -fuzz=^Fuzz -fuzztime=10s ./services/connector/internal/livewatch
go test -run=^$ -fuzz=^Fuzz -fuzztime=10s ./services/connector/internal/guacfilter
```

## Links & Security Disclosure

- Documentation & 10-minute quickstart: https://timedgate.com/docs/
- Interactive console sandbox (no signup): https://app.timedgate.com/sessions/
- Offline WebCrypto Ed25519 evidence verifier: https://timedgate.com/trust/
- Release changelog: https://timedgate.com/changelog/
- Security vulnerabilities: report privately to `security@timedgate.com` (see [`SECURITY.md`](./SECURITY.md)).

## License

Apache License 2.0. See [`LICENSE`](./LICENSE).
