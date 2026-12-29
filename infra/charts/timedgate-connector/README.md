# TimedGate Customer VPC Connector: Production Helm Chart (`v1.3.0`)

Hardened, outbound-only Kubernetes Helm chart for deploying the **TimedGate Zero-Custody PAM VPC Connector** and isolated **Guacamole (`guacd`)** browser protocol renderer.

## Security Architecture

This chart enforces **100%** of TimedGate's hardened Kubernetes invariants out of the box:

- **Zero Inbound Ports:** Persistent outbound-only mTLS 1.3 (`TCP :443`) to TimedGate Relay using AWS KMS HSM-signed SPIFFE certificates that auto-rotate on Day 23.
- **Pod Security Standards (`restricted`):** `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, pinned immutable image SHA-256 digests.
- **Strict `guacd` Isolation:** `guacd` runs in its own Deployment (`runAsUser: 1000`, `automountServiceAccountToken: false`) behind a headless Service (`clusterIP: None` so CoreDNS returns backing Pod IPs for `allowedGuacdIPs`) with a zero-trust `NetworkPolicy` blocking all Internet, DNS, cloud IMDS, and VPC target egress.
- **Active/Active StatefulSet Persistence:** Per-pod 1Gi PVCs store Day-23 auto-rotated mTLS certificates and the single-use `jtis.json` anti-replay store across node drains.
- **ConfigMap-Before-Secret Precedence:** Non-secret defaults in the ConfigMap are loaded before `existingEnvSecret` in `envFrom`, so any key in your Secret overrides cleanly without `env:` shadowing.
- **Read-Only `0400` SSH User CA Mount:** Shared Ed25519 OpenSSH User CA private key is mounted as a `0400` file (`TG_SSH_CA_KEY_FILE`) rather than exposed as an environment variable.

## Prerequisites

- Kubernetes `>= 1.25` with a CNI supporting `networking.k8s.io/v1` `NetworkPolicy` (Cilium, Calico, AWS VPC CNI Network Policy, Azure Cilium).
- Helm `>= 3.12`.
- At least one customer approval trust anchor configured (`idp.issuer` + `idp.clientId` + `idp.jwksUrl`, `TG_BYO_APPROVER_PUBKEY`, or `TG_WEBAUTHN_APPROVER_PUBKEYS`). The Connector fails closed if none is provided.

## Quick Install

```bash
# 1. Create a Pod Security Standards `restricted` namespace
kubectl create namespace timedgate
kubectl label namespace timedgate \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted

# 2. Generate a shared Ed25519 OpenSSH User CA key for HA replicas (optional if using external Vault only)
ssh-keygen -t ed25519 -N "" -f ./tg_ssh_ca -C "timedgate-ssh-user-ca"
kubectl -n timedgate create secret generic timedgate-ssh-ca \
  --from-file=id_ed25519=./tg_ssh_ca
rm -f ./tg_ssh_ca ./tg_ssh_ca.pub

# 3. Create the Connector bootstrap & secrets Secret (use a tg_pool_* HA token)
kubectl -n timedgate create secret generic timedgate-connector-env \
  --from-literal=TG_ORG_ID="<your-org-uuid>" \
  --from-literal=TG_ENROLL_TOKEN="<tg_pool_ha_enroll_token>" \
  --from-literal=TG_BYO_APPROVER_PUBKEY="<optional-ed25519-pubkey>"

# 4. Install the Helm chart
helm upgrade --install timedgate-connector https://timedgate.com/downloads/timedgate-connector-1.3.0.tgz \
  --namespace timedgate \
  --set allowedCidrs="10.0.0.0/8" \
  --set idp.issuer="https://<your-idp>" \
  --set idp.clientId="<your-oidc-client-id>" \
  --set idp.jwksUrl="https://<your-idp>/.well-known/jwks.json"
```

## Cloud Workload Identity Examples

### AWS EKS IRSA (Recommended for AWS Secrets Manager & BYO S3 WORM)

```yaml
serviceAccount:
  automountServiceAccountToken: false
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/TimedGateConnectorRole-us-east-1
vault:
  s3Bucket: acme-timedgate-worm-us-east-1
  s3Region: us-east-1
```

### AWS EKS Pod Identity

```yaml
networkPolicy:
  allowEksPodIdentityAgent: true # Allows 169.254.170.23:80 while keeping EC2 IMDSv4 169.254.169.254/32 blocked
```

### GCP GKE Workload Identity

```yaml
serviceAccount:
  automountServiceAccountToken: true
  annotations:
    iam.gke.io/gcp-service-account: timedgate-connector@my-gcp-project.iam.gserviceaccount.com
vault:
  gcpAllowedProjects: "my-gcp-project"
```

### Azure AKS Workload Identity

```yaml
serviceAccount:
  automountServiceAccountToken: true
  annotations:
    azure.workload.identity/client-id: "00000000-0000-0000-0000-000000000000"
  labels:
    azure.workload.identity/use: "true"
vault:
  azureAllowedVaults: "corp-prod-kv"
```

## Key Values Reference

| Parameter | Default | Description |
| --- | --- | --- |
| `connector.replicas` | `2` | Active/Active Connector StatefulSet replica count |
| `connector.image.repository` | `public.ecr.aws/y8q5z3n9/timedgate-connector` | Connector OCI repository |
| `connector.image.digest` | `sha256:210832ee...` | Immutable multi-arch SHA-256 digest (Cosign-verified) |
| `connector.persistence.enabled` | `true` | Per-pod 1Gi PVC for auto-rotated mTLS certs & `jtis.json` |
| `guacd.enabled` | `true` | Deploy isolated zero-egress `guacd` for browser SSH/RDP |
| `guacd.replicas` | `2` | Isolated `guacd` Deployment replica count |
| `guacd.image.digest` | `sha256:8974eaa9...` | Pinned `guacamole/guacd:1.6.0` SHA-256 digest (CVE-2024-35164 patched) |
| `orgId` | `""` | Workspace UUID (or provide `TG_ORG_ID` in `existingEnvSecret`) |
| `existingEnvSecret` | `timedgate-connector-env` | Existing Secret loaded after ConfigMap in `envFrom` |
| `relayMtlsAddr` | `tunnel-east.timedgate.com:443` | Outbound mTLS 1.3 Relay endpoint |
| `allowedCidrs` | `10.0.0.0/8` | Comma-separated private VPC CIDRs allowed for targets |
| `idp.issuer` / `clientId` / `jwksUrl` | `""` | Direct in-VPC Customer IdP OIDC JWKS verification |
| `vault.prefix` | `timedgate/` | Mandatory secret path prefix across Vault providers |
| `sshCa.existingSecret` | `timedgate-ssh-ca` | Optional Secret mounted read-only `0400` at `/var/run/secrets/timedgate-ssh-ca` |
| `sshCa.allowedPrincipals` | `""` | Optional CSV allowlist of permitted OpenSSH User CA principals |
| `sshCa.enableLoopbackForward` | `false` | Permit `127.0.0.1` loopback forwarding for IDE Remote-SSH |
| `shadowAttestPubkey` | `""` | Pinned Ed25519 public key verifying read-only Live Shadow requests |
| `networkPolicy.enabled` | `true` | Enforce strict zero-trust `NetworkPolicy` for `connector` & `guacd` |
| `networkPolicy.allowEksPodIdentityAgent` | `false` | Permit narrow `/32` egress to `169.254.170.23:80` |
| `podDisruptionBudget.enabled` | `true` | Create `PodDisruptionBudget` (`minAvailable: 1`) for both workloads |

## Verification & Uninstall

```bash
# Run in-VPC preflight trust-boundary & mTLS check
kubectl -n timedgate exec statefulset/timedgate-connector -c connector -- /connector doctor

# Uninstall release (PVCs are retained by Kubernetes StatefulSet default; delete manually if desired)
helm uninstall timedgate-connector -n timedgate
```
