# Reproducible provider security patch

The official Cloudflare 5.24.0 and 5.28.0 executables were built with Go 1.25.8.
The [dependency review](dependency-security.md) records older client-side
vulnerabilities in that runtime. The optional build below preserves the Cloudflare
5.28.1 provider source and updates its compiler and Go dependency graph. It is a
**project-maintained derivative**, not an official Cloudflare release.

The pin trails the deployed lock, which records **5.30.0**, and that drift is
recorded rather than implied. Cloudflare 5.29.0 introduced
`internal/services/load_balancer/plan_protocol_test.go`, whose
`TestLoadBalancerRemovedConfigurationResetsAPIDefaults` fails on 5.29.0 and 5.30.0
for any environment with a Terraform CLI present
(`ttl` expected `30`, got `120`, at line 575), on Terraform 1.15.7 and 1.16.6
alike and on pristine upstream source with no overlay. Upstream cannot see it:
their unit shards run only on `workflow_dispatch` on a self-hosted runner and the
test skips when no CLI is on `PATH`. 5.28.1 is therefore the newest version whose
suite this repository can run to completion. `manifest.json` carries the waiver —
the failing test, the assertion, and an expiry date — and `verify_lock_version`
refuses to qualify once it is missing, incomplete or expired.

Renovate moves `.terraform.lock.hcl` with the registry release and deliberately
excludes `security/provider/**`, so the pinned derivative moves only when someone
requalifies it. Both qualifications therefore refuse to run when the lock's
recorded provider version differs from the pinned `upstream_version`, and the
gate stays red until the pin is refreshed at the version the repository deploys.
A repository without a committed lock cannot be qualified at all.

`security/provider/manifest.json` pins the original upstream commit and archive
SHA-256, the exact replacement `go.mod`/`go.sum` hashes, Go 1.27.5, and the scanner
version. Cloudflare 5.28.1 ships x/net 0.52.0, x/text 0.36.0, x/crypto 0.50.0 and
gRPC 1.79.3; the derivative raises exactly the reviewed floors:
x/net 0.64.0, x/text 0.44.0, x/crypto 0.60.0, x/mod 0.42.0, x/sys 0.50.0,
x/sync 0.25.0, x/tools 0.52.0 and gRPC 1.83.2. It also pins Goldmark 1.7.17, which fixes
[GO-2026-5320](https://pkg.go.dev/vuln/GO-2026-5320) in the documentation dependency graph.
This change does not establish that the provider runtime exposes the affected HTML renderer.
The x/net update removes the affected HTML parser and renderer versions in
[GO-2026-6860](https://pkg.go.dev/vuln/GO-2026-6860) and
[GO-2026-6866](https://pkg.go.dev/vuln/GO-2026-6866) from the selected module graph.
No provider resource implementation is patched. The internal version string is
`5.28.1-openssf.1`, and the original Apache-2.0 license is retained with the output.
The compiler update addresses [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809),
which adds rejection of distrusted intermediate certificates in `crypto/x509`.
It requires fresh qualification; receipts from a Go 1.27.2 build do not qualify
this derivative. Existing installed providers are not updated by this source change.

## Build and qualify

Install an official Go 1.27.5 archive after checking its publisher SHA-256.
The Python source downloader requires OpenSSL 3 and applies security level 3
(with any stronger existing policy preserved), hostname/trust verification and
TLS 1.2 or newer. This rejects RSA keys below 3072 bits throughout the chain;
GitHub's ECDSA chain is supported. Only HTTPS redirects between github.com and
codeload.github.com are accepted. The verified Go subprocesses use
`GODEBUG=fips140=on`, including module and scanner downloads. Custom trust stores
or proxies need separate qualification. Pass
the actual executable, not an assumption about `GOTOOLCHAIN` selection:

```sh
python3 scripts/build_secure_provider.py \
  --go /absolute/path/to/go/bin/go \
  --platform linux_amd64 \
  --output /absolute/path/to/new-provider-build
```

The new directory must not already exist. The command downloads pinned public
source and verified Go modules, runs `govulncheck`, runs upstream non-acceptance
unit tests, then builds and inspects the executable. It rejects archive links and
path traversal, removes inherited cloud credentials and compiler settings, and
records logs, dependency files, the upstream license and `provenance.json`.
The upstream suite runs with `-short` and excludes only names matching
`^TestAcc($|[A-Z_])`; names such as `TestAccount...` and `TestAccess...` remain
included. Existing upstream skips remain in effect, so this is not acceptance
qualification and does not claim every declared test executes. All packages and
production source remain present. Test binaries omit debug symbols to reduce
linking work; their assertions and package initialization remain unchanged.
No Terraform command, provider installation, infrastructure change, or state
access occurs.

The standalone test stage has a bounded 12-hour limit; other build stages have
a one-hour limit. Allow several hours for a fresh full upstream test build on
a small workstation. This is not a quick installation step: measured hosted
runs needed up to 28 minutes before their first large package completed, and
two 49–50-package partitions exceeded a 70-minute test budget. CI therefore
divides the complete `go list ./...` package inventory into sixteen disjoint,
deterministic partitions of 24–25 packages on independent Ubuntu workers. It does
not remove test files, acceptance helpers, package initialization, packages
without test files, or any unit-test assertions. Every partition uses the same
`-short`, `-count=1` and acceptance-name filter described above. A shard writes
only its logs and a success receipt; it cannot emit a production binary or claim
that the entire suite passed.

Each shard test stage has a 90-minute limit within a 110-minute job budget,
leaving room for source preparation and diagnostic uploads. The final validation
job retains its 90-minute budget. All jobs retain logs even if a stage fails. The
final required validation job rejects any failed, skipped or cancelled matrix.
Before its full production build, it independently enumerates the exact patched
source again and checks all sixteen receipt indices, the exact non-overlapping
union, per-package Go result lines, and retained log hashes. Receipts must match
the checkout commit, source archive and module hashes, compiler, native/target
platforms, test command and qualification script hashes. Missing, duplicated,
altered or stale evidence fails the job. The production build and all existing
Terraform/OpenTofu transport, mocked-plan and actual-wrapper checks follow only
after this reconciliation. These internal CI options do not change the default
standalone command above, which still executes the entire suite itself.

### Shared runner capacity and scheduled scans

Full qualification keeps all sixteen partitions but runs at most four at a time.
This bounds provider tests to four runners instead of occupying sixteen slots in
the organization's shared queue. A cold qualification can consequently take up
to four waves plus final validation; this trades wall time for capacity available
to other projects. Stage durations and success/failure are retained in
`stage-timings.jsonl` so preparation, compilation and scanning costs can be
measured separately. Compiler/module caches remain isolated between jobs.

A run may reuse a successful default-branch qualification of the **same pinned
inputs**, at most **seven days** old, whatever the trigger. The inputs are the
upstream commit and archive digest, the replacement `go.mod`/`go.sum` hashes, the
compiler, the two qualification scripts, the recorded test command, both
platforms and the `.terraform.lock.hcl` digest. The selector verifies all sixteen
successful jobs and final validation, GitHub artifact digests, every receipt and
log through the same reconciler as a full build, and rebuilds that input context
from the current checkout, so any difference — including a Renovate bump of the
lock — falls back to full qualification. Only a run that qualified every shard
itself can be reused; a run that adopted another run's receipts never is.
Missing, expired, duplicated, inconsistent or inaccessible evidence also falls
back to full qualification, and a manual invocation always qualifies.

Reuse skips the sixteen compilations, not the attestation: the validation job
downloads the qualified run's receipts by run id and still verifies the pinned
source, builds and inspects the executable, and runs the Terraform/OpenTofu TLS,
mocked-plan and wrapper checks. The seven-day window is what keeps a scheduled
run from ever attesting a month-old build.

Even when reuse is allowed, a new isolated `--scan-only` invocation verifies the
source archive and module hashes and queries current vulnerability advisories.
It emits `source-scan.json`, logs and timings, **no binary or new unit-test
qualification**. The required gate still fails on a scanner error. Full runs
also retain their existing fresh scans, TLS tests, production build and policy
checks. Nothing installs the provider or performs a live Terraform apply.

Package
completion output is also streamed during the run. An interrupted or timed-out
stage stops its entire compiler process group and cannot produce completed
provenance. Two concurrent Go package workers and `GOMAXPROCS=2` bound the load;
the [public Ubuntu runner](https://docs.github.com/en/actions/reference/runners/github-hosted-runners-for-public-repositories) has four CPUs and 16 GB of memory. Partitioning addresses measured compilation/linking cost;
it does not treat an earlier timeout or partial package list as a passing suite.

The source scan is a call-graph analysis, not a claim that every behavior is
tested. A nonzero scanner result or unit-test failure prevents a completed
provenance record. Scanner results may change when the public advisory database
changes even with identical source. The build does not promise bit-for-bit
reproducibility across different host toolchains; its inputs and output checksum
are recorded so that the result can be independently inspected.

Before selecting the derivative, run all eight real transport calibrations with
the intended qualified engine on Linux:

```sh
TLS_TEST_TERRAFORM=/absolute/path/to/terraform-or-tofu \
TLS_TEST_PROVIDER_DIR=/absolute/path/to/new-provider-build \
TLS_TEST_PLATFORM=linux_amd64 python3 scripts/test_tls_profile.py
```

Use the prerequisites and [strict TLS settings](TLS_PROFILE.md). Both the module
downloader and the actual provider must accept RSA-2048, accept RSA-2047 in the
ordinary calibration, and reject RSA-2047 in strict mode before HTTP or
Authorization reaches the fixture. This test uses synthetic credentials and
never applies infrastructure. Engine and provider advisories must still be
reviewed independently; a key-length test cannot establish their absence.

## Recommended local execution profile

For a new independent deployment, export the reviewed repository into a new
private workspace. Remove the commented `cloud {}` example from that copy and
remove its copied `.terraform.lock.hcl` so the disclosed derivative receives its
own lock digest. The module's explicit provider origins and version constraint
support OpenTofu 1.13.1 directly. Configure only resources assigned to this new
state; do not target resources already managed by another deployment.

Run the wrapper from the reviewed original checkout for every command:

```sh
python3 scripts/run_secure_profile.py --tofu /VERIFIED/tofu \
  --provider-dir /PRIVATE/cloudflare-provider --platform linux_arm64 \
  --local-provider-archive /VERIFIED/terraform-provider-local_2.9.1_linux_arm64.zip \
  --directory /NEW/PRIVATE/WORKSPACE init
python3 scripts/run_secure_profile.py --tofu /VERIFIED/tofu \
  --provider-dir /PRIVATE/cloudflare-provider --platform linux_arm64 \
  --local-provider-archive /VERIFIED/terraform-provider-local_2.9.1_linux_arm64.zip \
  --directory /NEW/PRIVATE/WORKSPACE plan -var-file=local.secrets.tfvars -out=reviewed.tfplan
# Only after reviewing the exact plan and approving its intended changes:
python3 scripts/run_secure_profile.py --tofu /VERIFIED/tofu \
  --provider-dir /PRIVATE/cloudflare-provider --platform linux_arm64 \
  --local-provider-archive /VERIFIED/terraform-provider-local_2.9.1_linux_arm64.zip \
  --directory /NEW/PRIVATE/WORKSPACE apply reviewed.tfplan
```

The wrapper checks the exact official engine hash/version, derivative manifest
and binary hash, and locked official local-provider ZIP on each invocation. It
uses a filesystem-only mirror with no fallback to the old Cloudflare binary,
forces FIPS TLS, retains only explicit variable/authentication inputs, and
rejects cloud/remote-backend declarations or cached remote configuration. The
provider IPC retains AutoMTLS; child processes use umask 0077 so Unix sockets
and newly created state remain private even under a permissive caller umask. Only recorded engine platforms are accepted.

This is an explicit local deployment option. It does not upgrade existing state,
change the original repository lock, or replace providers in HCP remote workers.
Existing deployments need a separately reviewed state/provider migration and
acceptance plan. Do not remove state or `.terraform` directories as an automatic
migration step. Live apply has not been performed by this qualification.

## Validate this repository with the derivative

After a completed build, verify the derivative against this repository's actual
schema and all four mocked plan tests using verified OpenTofu 1.13.1:

```sh
python3 scripts/check_secure_provider.py \
  --engine /absolute/path/to/tofu \
  --provider-dir /absolute/path/to/new-provider-build \
  --local-provider-archive /absolute/path/to/terraform-provider-local_2.9.1_linux_amd64.zip \
  --platform linux_amd64
```

The helper verifies derivative provenance and binary digest, checks the official
local-provider archive against the existing repository lock, then builds a
filesystem-only mirror in a disposable directory. Only that copy's provider
locks change. OpenTofu's unsupported `override_during` syntax is removed while
preserving all policy assertions. It runs format/init/validate/test with the
strict TLS environment, without credentials, backend initialization, live API
calls or apply. The original files and state are untouched.

These build and validation helpers are local operator tools. Their explicit
`--go`, `--engine`, `--provider-dir` and `--output` filesystem arguments are under
the caller's authority; there is no HTTP endpoint, chatbot/LLM tool integration
or service accepting untrusted path requests. Do not expose them through such an
interface without a separate authorization and path-confinement design.
