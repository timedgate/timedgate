# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v1.3.x` | Yes |
| `< v1.3.0` | Security fixes roll forward to latest `v1.3.x` |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Email **`security@timedgate.com`** with:
1. Affected component (`tg` CLI, `services/connector`, `pkg/e2ee`, `pkg/grant`, `pgproxy`, `livewatch`, `guacfilter`, Helm chart, or Terraform provider).
2. Minimal reproduction steps or proof-of-concept payload.
3. Impact assessment (credential exposure, guardrail bypass, E2EE downgrade, SSRF, or privilege escalation).

See also `https://timedgate.com/.well-known/security.txt`.

### Response Targets

- **Initial acknowledgment:** within 24 hours
- **Triage & severity confirmation:** within 48 hours
- **Critical / High patch release:** target <= 7 days

## Verifying Official Release Artifacts

- **VPC Connector Container (`Cosign`):**
  ```bash
  cosign verify --key infra/cosign.pub \
    public.ecr.aws/y8q5z3n9/timedgate-connector@sha256:210832ee09a552abeebd2f807d000faadc298655b5544b8a8b834e36900c6c2b
  ```
- **`tg` CLI Binaries (`SHA-256`):**
  Verified automatically by [`scripts/install.sh`](./scripts/install.sh) against `https://timedgate.com/downloads/tg-SHA256SUMS.txt`, or build directly from source via `go install github.com/timedgate/timedgate/services/cli/cmd/tg@v1.3.0`.
- **Terraform Provider (`OpenPGP RSA-4096`):**
  Verified automatically by `terraform init` via Terraform Provider Registry Protocol v1 (`source = "timedgate.com/timedgate/timedgate"`).
