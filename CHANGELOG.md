# Source change history

## 2026-12-16

### Security

- Requalify the disclosed provider build at Cloudflare **5.28.1** from upstream
  commit `9b51a582458f5c5d46d8547ed2604fcba91fb861`, raising exactly the reviewed
  floors on its own graph: x/net 0.64.0, x/text 0.44.0, x/crypto 0.60.0,
  x/mod 0.42.0, x/sys 0.50.0, x/sync 0.25.0, x/tools 0.52.0 and gRPC 1.83.2. The
  internal version is `5.28.1-openssf.1`; no provider resource implementation is
  patched.
- **5.30.0 is unqualifiable, and the drift is recorded rather than hidden.** The
  deployed lock records 5.30.0; upstream 5.29.0 added
  `internal/services/load_balancer/plan_protocol_test.go`, whose
  `TestLoadBalancerRemovedConfigurationResetsAPIDefaults` fails on both 5.29.0 and
  5.30.0 for any environment with a Terraform CLI present — `ttl` expected `30`,
  got `120` at line 575 — on Terraform 1.15.7 and 1.16.6, and on pristine upstream
  source with no overlay. Upstream cannot see it: the unit shards run only on
  `workflow_dispatch` on a self-hosted runner and the test skips without a
  Terraform CLI. `security/provider/manifest.json` records the waiver with the
  failing test, the assertion and an expiry of 2027-01-16, and the gate refuses to
  qualify when that waiver is missing, incomplete or expired.
- The gate refuses to run when the lock's provider version and the manifest's
  pinned `upstream_version` disagree without such a waiver, so the two can no
  longer drift apart silently.

### CI

- Reuse a recent complete qualification of the same pinned inputs instead of
  requiring the sixteen shards on every push and pull request, and let the
  repository validation adopt those receipts by run id. The shards cost
  thirty to fifty minutes each and 99.96% of that is compiling the same graph;
  the tests themselves take sixteen seconds in total.

## 2026-11-02

### Security

- Select the disclosed `5.24.0-openssf.4` provider build with x/net 0.62.0 and
  its required companion module updates. Preserve the upstream provider source
  and all module requirements. Fresh sixteen-shard unit qualification and the
  existing production/TLS checks remain required; no infrastructure is applied.

### CI

- Use GitHub native auto-merge after approval and required checks, preserving
  the existing CI gate, CodeQL and Sonar requirements without a long polling job.

## 2026-10-22

### Security

- Select Go 1.27.3 for the disclosed `5.24.0-openssf.3` provider build to address
  [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in certificate verification.
  Preserve the upstream source and module graph. All sixteen unit-test shards
  and the existing production/TLS qualification must pass with fresh receipts
  before this build is selected. This does not replace an installed provider or
  modify infrastructure state.

## 2026-10-16

### Changes

- Validate the Scorecard 5.6 report contract without ignoring runtime errors.
- Exercise allowlist, service-token binding, tunnel JWT/catch-all and sensitive
  output behavior using four isolated mock plans. Reject empty/wildcard allowlists.
- Add a verified strict TLS profile and a FLOSS OpenTofu validation route.
- Document ownership, confidential conduct reporting and the current recovery gap.
- Update the official local provider to 2.9.1 and provide a disclosed Cloudflare
  provider build with Go 1.27.2 and updated security dependencies.
- Add a verified local-state execution wrapper that pins the engine and provider,
  excludes remote backends and preserves private IPC/state permissions.

### Upgrade

Source deliveries use the full immutable Git commit SHA; record it before an
update. Existing empty or wildcard allowlists now fail validation. Review an
explicit list of addresses. This source change does not migrate or apply state.

### Security

Mock plans and TLS fixtures use synthetic data only. Strict TLS is a documented
opt-in execution profile and may reject old endpoint certificates. Protect state
and generated credential files. No new application vulnerability identifier is
assigned. The disclosed provider build updates dependencies affected by
CVE-2026-32283 (TLS KeyUpdate handling), CVE-2026-32280 (certificate-chain
building) and CVE-2026-33814 (HTTP/2 transport). The
[dependency review](docs/dependency-security.md) links the upstream advisories
and distinguishes older official Cloudflare binaries from the disclosed build
and bounded engine/local-provider profiles. Select the new profile only after
all documented qualification steps pass; this source update does not replace
an existing deployment's provider or state automatically. Recent
engine advisories remain tracked; no claim covers arbitrary engine features or
an existing deployment that has not selected the verified profile.

## Previous source baseline — 2026-10-16

The preceding default-branch source provides a Cloudflare Access application,
email and service-token policies, a private local credential output, and optional
managed-tunnel ingress. Its validation-only workflow performs source/schema
checks. It does not distribute binary releases or apply infrastructure in CI.
