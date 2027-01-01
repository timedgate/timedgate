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

## Verifying Official Release Artifacts & Public Keys

- **VPC Connector Container (`Cosign`):**
  ```bash
  cosign verify --key infra/cosign.pub \
    public.ecr.aws/y8q5z3n9/timedgate-connector@sha256:210832ee09a552abeebd2f807d000faadc298655b5544b8a8b834e36900c6c2b
  ```
- **`tg` CLI (`Go Source & SHA-256`):**
  Build directly from tagged source:
  ```bash
  go install github.com/timedgate/timedgate/services/cli/cmd/tg@v1.3.0
  ```
  Prebuilt binaries are listed in `https://timedgate.com/downloads/tg-SHA256SUMS.txt`.
- **Kubernetes Helm Chart (`CNCF Artifact Hub`):**
  Listed at `https://artifacthub.io/packages/helm/timedgate/timedgate-connector` (`helm repo add timedgate https://timedgate.com/downloads`).
- **Terraform Provider (`OpenPGP RSA-4096`):**
  Source published at `https://github.com/timedgate/terraform-provider-timedgate` and verified by `terraform init` via `source = "timedgate.com/timedgate/timedgate"` (GPG key ID `0F53EAE7E77F133D`, public key at `https://timedgate.com/downloads/terraform/timedgate-terraform-gpg.pub`).
- **Public Sandbox Demo Evidence Ed25519 Key (`timedgate.com/trust/`):**
  - Endpoint: `https://timedgate.com/.well-known/timedgate-sandbox.pub`
  - Raw 32-byte Ed25519 Public Key SHA-256: `sha256:2057ee37258c18ec833412b1f47b33041cd1a90c99bf44079c2a21f73e4beb34`
  - Used exclusively to sign public sandbox demo bundles (`"sandbox": true`, `"key_purpose": "public_sandbox"`). Live customer evidence bundles are signed with workspace/control-plane attestation keys (`https://api.timedgate.com/v1/public/attestation-key`).
