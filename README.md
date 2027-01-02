# TimedGate (`tg` CLI, VPC Connector & IaC)

[![CI](https://github.com/timedgate/timedgate/actions/workflows/ci.yml/badge.svg)](https://github.com/timedgate/timedgate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/timedgate/timedgate.svg)](https://pkg.go.dev/github.com/timedgate/timedgate)
[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/timedgate)](https://artifacthub.io/packages/helm/timedgate/timedgate-connector)

This repository contains the Apache-2.0 open-source workstation and VPC components of [TimedGate](https://timedgate.com): every piece of Go code and infrastructure configuration that runs on an engineer's machine or inside a customer's private network.

## Split-Plane Architecture: Open vs. Hosted

| Component | Location | License | Purpose |
| :--- | :--- | :--- | :--- |
| `services/cli/cmd/tg` | Developer / DBA workstation | Apache-2.0 (this repo) | `tg` CLI (`tg ssh`, `tg db` loopback Postgres proxy, `tg rewind` `<1s` CAS SQL undo, `tg mcp` local AI agent MCP server with PII pattern redaction) |
| `services/connector` | Customer private VPC | Apache-2.0 (this repo) | Outbound-only TCP `:443` mTLS 1.3 Connector, Ephemeral OpenSSH User CA, 6 Vault adapters, PostgreSQL v3 wire proxy + Guarded DML savepoint pre-image capture, `mvdan.cc/sh/v3` command guardrail, Guacamole clipboard filter, S3 uploader |
| `pkg/e2ee`, `pkg/grant` & `pkg/rewind` | Workstation & VPC | Apache-2.0 (this repo) | `X25519 + HKDF-SHA256 + ChaCha20-Poly1305` end-to-end framing, Ed25519 / WebAuthn ES256 / OIDC JWKS / 2-of-N grant & mutation-approval verification, and optimistic-CAS SQL rewind planner |
| `infra/` | Customer IaC | Apache-2.0 (this repo) | Kubernetes Helm chart (`1.3.0`), Docker Compose kit (`guacd:1.6.0`), Terraform Provider (`1.3.0`), and BYO AWS S3 Object Lock CloudFormation |
| Control plane & relay | `api.timedgate.com` / `tunnel-east.timedgate.com` | Hosted SaaS | Multi-tenant policy engine, 1-of-N and 2-of-N approvals, Okta/Entra/Google OIDC & SCIM 2.0 offboarding, stateless browser SSH/RDP relay, optional Bedrock session summaries, and Vanta/Drata/Sprinto/Scytale evidence export |

## Security Properties Verifiable in Source

1. **In-VPC target credentials:** Target passwords and SSH keys are resolved inside your VPC from AWS Secrets Manager, HashiCorp Vault KV v1/v2, GCP Secret Manager, Azure Key Vault, 1Password Connect, or Kubernetes/Docker file secrets ([`services/connector/internal/vault/`](./services/connector/internal/vault/)), or minted per session via an in-VPC Ephemeral OpenSSH User CA ([`services/connector/internal/sshca/`](./services/connector/internal/sshca/)), with best-effort memory zeroing after handshake.
2. **Custody & transport boundaries:** `tg ssh`, `tg db`, and `tg mcp` establish an end-to-end encrypted tunnel (`X25519 + HKDF-SHA256 + ChaCha20-Poly1305`, [`pkg/e2ee/e2ee.go`](./pkg/e2ee/e2ee.go)) between the workstation and your VPC Connector, so neither Cloudflare nor our relay can read traffic in transit. Browser SSH and Windows RDP sessions transit Cloudflare TLS and render in memory at our AWS relay; use the CLI when end-to-end encryption is required.
3. **In-VPC grant verification:** Your Connector verifies Customer IdP OIDC tokens, WebAuthn ES256 passkey assertions, browser Ed25519 approver keys, and 1-of-N / 2-of-N distinct approver signatures before dialing targets ([`pkg/grant/`](./pkg/grant/)).
4. **PostgreSQL v3 wire proxy & TimedGate Rewind:** Combines read-only role enforcement and `default_transaction_read_only` with wire-protocol inspection across Simple and Extended Query flows, or enforces table-scoped Guarded DML (`db_write_policy.mode = "guarded_dml"`) with `SAVEPOINT` pre-images, `1..10`-row auto-commits, `11..500`-row zero-lock peer approval holds, fail-closed S3 delta sealing before `COMMIT`, and `<1s` optimistic-CAS SQL undo ([`services/connector/internal/pgproxy/`](./services/connector/internal/pgproxy/), [`pkg/rewind/`](./pkg/rewind/)).
5. **Typed command guardrails & RDP clipboard controls:** Parses typed shell input with `mvdan.cc/sh/v3/syntax` as an inline tripwire alongside OS and IAM boundaries ([`services/connector/internal/livewatch/`](./services/connector/internal/livewatch/)), and enforces Guacamole wire-level paste-in-only clipboard policy ([`services/connector/internal/guacfilter/`](./services/connector/internal/guacfilter/)).
6. **Human-sponsored MCP proxy (`tg mcp`):** Runs locally over `stdio` for Claude Code and Cursor using human-sponsored `tg_agt_*` tokens (`<=60m` max TTL, read-only SQL by default or scoped `guarded_dml` Rewind on authorized tables) and redacts common PII and secret patterns locally across query rows and 3-way CAS conflict diffs before output reaches the model ([`services/cli/cmd/tg/mcp.go`](./services/cli/cmd/tg/mcp.go), [`mcp_scrub.go`](./services/cli/cmd/tg/mcp_scrub.go)).

## Install or Build `tg` CLI (`v1.4.0`)

```bash
go install github.com/timedgate/timedgate/services/cli/cmd/tg@v1.4.0
tg --version
```

Prebuilt `darwin` / `linux` / `windows` binaries and `tg-SHA256SUMS.txt` are also published under `https://timedgate.com/downloads/` (see [`scripts/install.sh`](./scripts/install.sh)).

## Claude Code & MCP Setup (`tg mcp`)

Store your sponsored `tg_agt_*` token in a dedicated `0600` config file so secrets never sit in CLI `argv` or `~/.claude.json`:

```bash
# 1. Save your tg_agt_* token from Request Access -> Agent tokens into ~/.config/timedgate/agent.tok (chmod 600)
env -u TG_TOKEN -u TG_API_KEY TG_CONFIG_FILE="$HOME/.config/timedgate/agent.json" tg login --token-stdin < ~/.config/timedgate/agent.tok

# 2. Register tg mcp with Claude Code
claude mcp add --transport stdio --scope user timedgate -- \
  env -u TG_TOKEN -u TG_API_KEY TG_CONFIG_FILE="$HOME/.config/timedgate/agent.json" tg mcp
```

Exposed MCP tools: `timedgate_list_targets`, `timedgate_request_access`, `timedgate_query_postgres`, `timedgate_exec_ssh_diagnostic`, `timedgate_mutate_postgres`, and `timedgate_rewind_postgres`.

## Deploy or Verify the VPC Connector

```bash
# Verify the official multi-arch image with Sigstore Cosign
cosign verify --key infra/cosign.pub \
  public.ecr.aws/y8q5z3n9/timedgate-connector@sha256:210832ee09a552abeebd2f807d000faadc298655b5544b8a8b834e36900c6c2b

# Install via Helm repository (listed on CNCF Artifact Hub)
helm repo add timedgate https://timedgate.com/downloads
helm upgrade --install timedgate-connector timedgate/timedgate-connector \
  --version 1.3.0 -n timedgate --create-namespace \
  --set existingEnvSecret=timedgate-connector-env
```

- **Helm Chart on CNCF Artifact Hub:** https://artifacthub.io/packages/helm/timedgate/timedgate-connector
- **Terraform Provider Repository:** https://github.com/timedgate/terraform-provider-timedgate
- **Docker Compose Kit (`guacd:1.6.0`):** [`infra/connector/docker-compose.customer.yml`](./infra/connector/docker-compose.customer.yml)
- **BYO AWS S3 Object Lock CloudFormation:** [`infra/aws-byo-onboarding.yaml`](./infra/aws-byo-onboarding.yaml)

## Run the Test & Fuzz Suite Locally

```bash
go test -race ./pkg/... ./services/...
(cd infra/terraform-provider-timedgate && go test ./...)
```

## Links & Security Disclosure

- Documentation & 10-minute quickstart: https://timedgate.com/docs/
- Interactive console sandbox (no signup): https://app.timedgate.com/sessions/
- Browser Ed25519 evidence verifier: https://timedgate.com/trust/
- Release changelog: https://timedgate.com/changelog/
- Security vulnerabilities: report privately to `security@timedgate.com` (see [`SECURITY.md`](./SECURITY.md)).

## License

Apache License 2.0. See [`LICENSE`](./LICENSE).
