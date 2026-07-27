# Security Hardening Submission

## 1. Ranked Issue Table

| # | Issue | File(s) | Severity | Blast Radius |
|---|-------|---------|----------|--------------|
| 1 | **Credentials committed in plaintext** — AWS keys and DB password in `terraform.tfvars` | `terraform/terraform.tfvars` | CRITICAL | Full AWS account takeover + DB exfiltration from any repo clone |
| 2 | **S3 call-recordings bucket is `public-read`** — raw borrower PII downloadable by anyone | `terraform/main.tf` | CRITICAL | Immediate SOC2 failure; regulatory breach |
| 3 | **`pull_request_target` + PR head checkout = RCE with secrets** — malicious PR modifies workflow and gets all repo secrets | `.github/workflows/pr-checks.yml` | CRITICAL | Full supply-chain compromise; attacker gets all CI secrets |
| 4 | **CI workflow echoes secrets into build logs** — `echo ${{ secrets.DB_PASSWORD }}` prints in plain text | `.github/workflows/deploy.yml` | CRITICAL | Secrets visible to all repo readers with Actions access |
| 5 | **KMS key policy: `Principal: "*"` on Decrypt** — any AWS account can decrypt transcripts | `terraform/main.tf` | CRITICAL | All encrypted transcripts readable by any AWS principal worldwide |
| 6 | **Transcripts bucket policy: `Principal: "*"` on `s3:GetObject`** — public read overrides private ACL | `terraform/main.tf` | CRITICAL | PII exposed publicly despite private ACL |
| 7 | **App node IAM: `Action:* Resource:*`** — AdministratorAccess on every EC2 node | `terraform/iam.tf` | CRITICAL | Compromised pod = full AWS account takeover |
| 8 | **Secrets hardcoded as env vars in K8s manifest** — DB password, AWS key, OpenAI key in plaintext | `k8s/deployment.yaml` | CRITICAL | Visible in `kubectl describe`, etcd, and git history |
| 9 | **Voice-gateway: `privileged: true` + `runAsUser: 0`** — root with full host kernel access | `k8s/deployment.yaml` | HIGH | RCE in audio bridge = full node compromise |
| 10 | **RDS `publicly_accessible = true`** — database reachable directly from the internet | `terraform/main.tf` | HIGH | Combined with leaked password = instant full DB access from anywhere |
| 11 | **SSH port 22 open to `0.0.0.0/0`** | `terraform/main.tf` | HIGH | Internet-wide brute-force attack surface |
| 12 | **All TCP ports 0–65535 open to `0.0.0.0/0` on app nodes** | `terraform/main.tf` | HIGH | Every service on every node exposed to the internet |
| 13 | **`lifecycle { ignore_changes = [ingress] }`** — Terraform permanently ignores SG drift | `terraform/main.tf` | HIGH | IaC control of the core security boundary is silently broken; audit evidence invalid |
| 14 | **`asr-streamer` bound to `ClusterRole: edit`** | `k8s/rbac.yaml` | HIGH | Compromised pod can read all Secrets and modify all Deployments in namespace |
| 15 | **Voice-gateway resource requests: 16 CPU / 64 GiB (scheduling bug)** — exceeds largest allowed node | `k8s/deployment.yaml` | HIGH | Both pods permanently Pending; voice product is completely down |
| 16 | **Voice-gateway `limits: {}`** — no upper bound on CPU/memory | `k8s/deployment.yaml` | HIGH | Pod can consume entire node, evicting all other workloads |
| 17 | **CI OIDC condition `repo:prodigal/*:*`** — any org repo can assume the deploy role | `terraform/iam.tf` | HIGH | Any compromised repo in the org gets EKS + ECR access |
| 18 | **CI deployer has `ec2:RunInstances`** — pipeline can spin up arbitrary EC2 | `terraform/iam.tf` | HIGH | Unlimited cost; attacker-controlled compute for data exfiltration |
| 19 | **Third-party action pinned at `@main` + receives AWS deploy key** | `.github/workflows/pr-checks.yml` | HIGH | Malicious push to action's `main` = credentials stolen on next PR |
| 20 | **Liveness probe on `/health/deep` checks Postgres + Redis** with `failureThreshold: 2` | `k8s/asr-streamer.yaml` | HIGH | 10-second DB blip kills the pod; cascades storage hiccup into app outage |
| 21 | **Egress NetPol blocks Postgres and Redis** — liveness probe can never succeed | `k8s/asr-streamer.yaml` | HIGH | Pods in permanent restart loop; netpol and health probe are a deadlock |
| 22 | **RDS `backup_retention_period = 0`** — zero automated backups | `terraform/main.tf` | HIGH | Any data loss event is permanent and unrecoverable |
| 23 | **RDS `deletion_protection = false`** | `terraform/main.tf` | MEDIUM | Accidental `terraform destroy` = permanent data loss |
| 24 | **Vendor analytics trusts entire vendor account (`root`)** | `terraform/iam.tf` | MEDIUM | Any identity in vendor account can assume this role |
| 25 | **Vendor analytics reads raw call-recordings bucket (PII)** | `terraform/iam.tf` | MEDIUM | Third-party has access to raw borrower recordings |
| 26 | **call-recordings bucket has no encryption** | `terraform/main.tf` | MEDIUM | PII at rest unprotected; SOC2 finding |
| 27 | **No S3 versioning on either bucket** | `terraform/main.tf` | MEDIUM | Accidental deletes are permanent |
| 28 | **No `aws_s3_bucket_public_access_block`** | `terraform/main.tf` | MEDIUM | Belt-and-suspenders protection absent; future ACL mistakes go unblocked |
| 29 | **Dockerfile `USER root`** | `Dockerfile` | MEDIUM | Any RCE = root in container |
| 30 | **Staging pipeline deploys to `proagent-prod`** | `.github/workflows/deploy.yml` | MEDIUM | Staging code lands directly in production |
| 31 | **Image tagged `:latest`** — no immutable tags | `.github/workflows/deploy.yml` | MEDIUM | Rollbacks impossible; can't tell what's running |
| 32 | **Terraform state is local** (no backend) | `terraform/main.tf` | MEDIUM | Concurrent applies corrupt state; state file contains DB password |
| 33 | **Single AZ; RDS has no subnet group** | `terraform/main.tf` | LOW | AZ outage = full downtime; no HA |
| 34 | **`terminationGracePeriodSeconds: 5`** — too short for live call drain | `k8s/asr-streamer.yaml` | LOW | Rolling deploys may drop in-flight calls |
| 35 | **Base image `python:3.11` unpinned** — not a digest | `Dockerfile` | LOW | Supply chain: base image can change silently |

---

## 2. What I Fixed, and Why in That Order

### Round 1 — Stop active data exposure (CRITICAL)

**Credentials in tfvars (#1)** — Fixed first. Real keys in git history are an active breach for every person who ever cloned the repo. Cleared the file, removed the credential Terraform variables entirely, added `.gitignore`, documented the correct pattern (credential chain / OIDC). In production, step 1 is rotate before reading anything else.

**S3 `public-read` on call-recordings (#2)** — Live borrower recordings publicly downloadable right now. Changed ACL to `private`, added `aws_s3_bucket_public_access_block`, and added KMS encryption that was missing entirely.

**`pull_request_target` RCE (#3)** — Switched to `pull_request` event (no secrets, read-only token, untrusted code cannot reach credentials). Removed AWS key from coverage action, pinned action to commit SHA.

**CI secret echo (#4)** — Removed both echo lines. Simple but frequently overlooked.

**KMS wildcard + transcripts bucket policy wildcard (#5, #6)** — Both policies had `Principal: "*"`. A private ACL plus a bucket policy granting `s3:GetObject` to `"*"` = public read (bucket policy wins). Scoped both to the `app_node` IAM role.

### Round 2 — Account-wide blast radius (CRITICAL/HIGH)

**App node `Action:*` (#7)** — Replaced with a minimal policy: ECR pull, the two S3 buckets, KMS via service condition. A compromised pod no longer owns the AWS account.

**K8s manifest secrets (#8)** — Replaced hardcoded `env.value` with `secretKeyRef`. Requires a Secret management operator (External Secrets / Sealed Secrets) — noted in comments.

**`privileged: true` / root (#9)** — Set `runAsNonRoot`, dropped all Linux capabilities, `readOnlyRootFilesystem`. This is the outermost public-facing layer; hardening it is the highest priority within the cluster.

### Round 3 — The product is completely down

**Voice-gateway scheduling bug (#15)** — Resource requests of 16 CPU / 64 GiB exceed the m5.2xlarge ceiling (8 vCPU, 32 GiB). Karpenter cannot provision a node that fits within the cost guardrail. Both pods are Pending indefinitely. Fixed to `2 CPU / 4 GiB` requests. These are conservative starting values — validate with Prometheus profiling.

**Liveness probe + netpol deadlock (#20, #21)** — Two bugs compounding: (a) liveness checks Postgres/Redis, (b) egress netpol blocks everything except voice-gateway pods. Postgres is unreachable → liveness always fails → pods perpetually restart. Fix A: split liveness (`/health/live`, process only) from readiness (`/health/deep`, full deps). Fix B: add Postgres, Redis, DNS, and kube-apiserver egress rules.

### Round 4 — Compliance and reduced blast radius

**RDS: public access, backups, deletion protection (#10, #22, #23)** — All three fixed. Backup retention and deletion protection are non-negotiable in SOC2 scope.

**Security groups (#11, #12, #13)** — Replaced with ALB-only ingress. Removed `lifecycle { ignore_changes = [ingress] }` — this was rationalising a process failure rather than fixing it.

**RBAC: `ClusterRole:edit` (#14)** — Replaced with a namespaced `Role` granting only `get` on ConfigMaps and one named Secret.

**CI OIDC + `ec2:RunInstances` (#17, #18)** — Locked OIDC to specific repo + branch. Removed unnecessary permissions.

**Vendor trust + raw PII access (#24, #25)** — Scoped to specific role + ExternalId. Restricted to `metadata/` prefix; vendor has no need for raw recordings.

**Terraform backend, private subnets, versioning, public access blocks** — Belt-and-suspenders on foundational hygiene.

**Dockerfile `USER root` (#29), deploy pipeline to prod (#30), `:latest` tag (#31)** — All fixed.

---

## 3. What I Did Not Fix (and Why)

**`terminationGracePeriodSeconds: 5` → 30s (#34)** — Changed to 30s as a safer default. The exact value depends on actual P99 call duration data the voice team should provide.

**Vendor analytics getting raw PII (#25)** — Restricted to `metadata/` prefix, but the deeper fix (giving the vendor an anonymised aggregate feed) requires a product decision about what data they actually need for their dashboards.

**Single AZ (#33)** — Added a second private subnet for RDS. Full multi-AZ NAT gateway redundancy has cost implications and needs an infrastructure team decision.

**No network policy for voice-gateway** — A namespace default-deny with explicit ingress from the ALB and egress to asr-streamer is the right end-state but requires knowing all telephony provider CIDR ranges.

**Terraform bootstrap** — Added the `backend "s3"` block but the S3 bucket and DynamoDB table need a one-time manual bootstrap before `terraform init` can use them.

**No SAST / image scanning in CI** — Adding Trivy (image scanning) and Checkov (IaC linting) as PR checks would catch regressions of this entire class of issue automatically. Prioritised the direct fixes here; this is the next thing to add.

---

## 4. Answers to the Three Questions

### Q1: Secrets, encryption, and SOC2 evidence for least-privilege

**How I'd handle secrets and encryption:**

- **AWS credentials:** OIDC everywhere. CI assumes an IAM role via GitHub's OIDC provider (no long-lived keys). Developers use `aws-vault` or IAM Identity Center. No credentials in code, tfvars, or environment variables.
- **Application secrets (DB password, API keys):** AWS Secrets Manager. The External Secrets Operator in EKS pulls them and creates Kubernetes Secrets on a rotation schedule. Pods reference secrets via `secretKeyRef`. Kubernetes etcd must have encryption at rest enabled.
- **Data at rest:** KMS-CMK encryption on both S3 buckets with key rotation enabled. RDS encryption at rest (should be added to `aws_db_instance`). KMS key policies scoped to specific IAM roles — not `"*"`.
- **Terraform state:** Encrypted in a separate S3 bucket with its own KMS key; DynamoDB for state locking.

**What I'd put in front of a SOC2 auditor:**

1. **IAM Access Analyzer report** — continuously evaluated; shows zero public or cross-account access on any resource.
2. **AWS Config rule results** — `s3-bucket-public-read-prohibited`, `rds-instance-public-access-check`, `iam-policy-no-statements-with-admin-access`, `kms-key-rotation-enabled`. Any drift triggers an alert and creates a finding.
3. **IAM policy printouts** — each role's policy attached to a change ticket, showing only required actions and resources.
4. **CloudTrail logs in a separate account** — 90-day retention of every `AssumeRole`, `s3:GetObject` on PII buckets, `kms:Decrypt`. Separate account so the application cannot tamper with audit logs.
5. **Secrets Manager rotation evidence** — rotation schedule showing DB password and API keys rotate on a defined interval with no manual access logged.
6. **Kubernetes RBAC audit** — `kubectl auth can-i --list --as=system:serviceaccount:proagent:asr-streamer` output showing the service account cannot read Secrets it doesn't own.

### Q2: What should block a deploy vs. only warn?

**Block (gate the PR or deploy):**

- Secrets in code (Gitleaks scan). Zero tolerance. A false positive is a 2-minute annotation fix; a missed secret is a breach.
- Exploitable critical CVEs (CVSS ≥ 9.0, public exploit, fix available) in image packages (Trivy). Block only on exploitable criticals where a fix exists — not on transitive-only or unfixable vulns.
- IaC rules for immediate data exposure (Checkov): `public-read` ACL, `publicly_accessible` RDS, `Principal:"*"` on KMS or S3 bucket policies. These are the exact class of bugs this repo had.
- Failed `kubectl rollout status` — deploy that doesn't reach `Available` within timeout auto-rolls back and fails the pipeline.

**Warn only:**

- High CVEs without a public exploit or where no fix is available (post to a security dashboard, track in a backlog).
- Medium IaC findings (missing versioning, no access logging, no MFA delete) — create a ticket, don't block the voice team's day.
- Performance regressions — surfaced in a separate load test step; team decides.

**Keeping the team from routing around controls:**

Gates must be fast. A check that adds 4+ minutes to every PR gets disabled eventually. Secret scanning and IaC lint should finish in under 60 seconds and run in parallel with unit tests so they don't sit on the critical path. The rule: if it's not fast and low-noise, it will be bypassed — and then you have no controls at all.

### Q3: The Kubernetes scheduling problem, the fix, and interaction with autoscaling and GPU cost

**What's going on:**

```yaml
resources:
  requests:
    cpu: "16"
    memory: "64Gi"
```

The cost guardrail limits the cluster to `m5.2xlarge` nodes (8 vCPU, 32 GiB). The voice-gateway requests 16 vCPU and 64 GiB — **twice the capacity of the largest allowed node**. Karpenter cannot provision any permitted instance type that satisfies those requests. The scheduler correctly reports `Insufficient cpu, Insufficient memory` on all existing nodes, and Karpenter won't launch a new node because no allowed type can fit the pod. Both replicas sit Pending indefinitely.

**The fix:**

```yaml
resources:
  requests:
    cpu: "2"
    memory: "4Gi"
  limits:
    cpu: "4"
    memory: "8Gi"
```

These are conservative starting values that fit two replicas on a single m5.2xlarge with headroom for system pods and the asr-streamer. They need to be validated against real Prometheus data (`container_cpu_usage_seconds_total`, `container_memory_working_set_bytes`) — if actual usage is consistently lower, requests can be reduced further to improve bin-packing and reduce cost.

**Interaction with autoscaling and GPU cost:**

Karpenter uses *requests* (not limits) to decide whether to provision a new node. If requests are too low, new pods get scheduled onto already-busy nodes until they OOM-kill each other. If requests are too high (the current bug), nothing schedules at all. Accurate requests mean Karpenter provisions nodes exactly when needed and consolidates (scale-down) when they are not.

For GPU cost: GPU nodes carry the taint `nvidia.com/gpu=true:NoSchedule`. The voice-gateway and asr-streamer manifests have no `tolerations` block, so they will never land on GPU nodes — correct behaviour. GPU nodes should be reserved for inference workloads. To ensure GPU nodes don't sit idle, the inference deployment needs both:

```yaml
tolerations:
  - key: nvidia.com/gpu
    operator: Equal
    value: "true"
    effect: NoSchedule
resources:
  limits:
    nvidia.com/gpu: 1   # without this limit, the pod won't actually get a GPU node
```

Without the `nvidia.com/gpu` resource limit, a pod can tolerate the taint but the scheduler won't place it on the GPU node. Karpenter's consolidation will then scale down idle GPU nodes automatically — keeping the GPU cost close to zero when inference demand is low.
