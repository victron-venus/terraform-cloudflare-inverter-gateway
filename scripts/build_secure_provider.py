#!/usr/bin/env python3
"""Build a disclosed provider patch; never install it, mutate locks or run Terraform."""

import argparse
import hashlib
import json
import os
import re
import signal
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from provider_test_shards import checked_inventory, partition, reconcile, write_receipt

SCAN_RECORD = "source-scan.json"
SCAN_LOG = "source-vulnerabilities.log"
LOCKFILE = ".terraform.lock.hcl"
ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    """Return the integrity digest for a local artifact."""
    # Every caller hashes either a pinned file of this checkout or the scan artifact
    # whose own digests are checked against the manifest, so no path arrives unreviewed.
    return hashlib.sha256(path.read_bytes()).hexdigest()  # NOSONAR


def lock_digest(root):
    """Bind a qualification to the provider lock this repository is beholden to.

    The lock is the artefact that says which provider build the Terraform here
    uses, so a receipt is only meaningful alongside the lock it was produced
    under. A repository without a committed lock cannot be qualified at all.
    """
    path = Path(root) / LOCKFILE
    if not path.is_file():
        raise SystemExit(
            f"Expected a committed {LOCKFILE} beside the pinned provider: {path}"
        )
    return digest(path)


def lock_version(root, manifest):
    """Read the provider version the Terraform in this repository deploys."""
    lock = (Path(root) / LOCKFILE).read_text()
    block = re.search(
        r'provider\s+"' + re.escape(manifest["provider_address"]) + r'"\s*\{(.*?)\}',
        lock,
        re.S,
    )
    version = re.search(r'version\s*=\s*"([^"]+)"', block.group(1)) if block else None
    if version is None:
        raise SystemExit(
            f"{LOCKFILE} records no version for {manifest['provider_address']}"
        )
    return version.group(1)


WAIVER_FIELDS = (
    "deployed_lock_version",
    "qualified_upstream_version",
    "blocking_test",
    "blocking_assertion",
    "expires",
)


def waiver_problem(manifest, locked, today):
    """Return why a recorded drift waiver is unusable, or None when it holds.

    A pin may trail the lock only behind a complete, dated waiver that names the
    version it justifies. Anything missing, mismatched or expired is refused.
    """
    waiver = manifest.get("drift_waiver")
    if not waiver:
        return "no drift waiver is recorded"
    missing = [field for field in WAIVER_FIELDS if not waiver.get(field)]
    if missing:
        return "the drift waiver is missing " + ", ".join(missing)
    if waiver["deployed_lock_version"] != locked:
        return f"the drift waiver names lock version {waiver['deployed_lock_version']}"
    if waiver["qualified_upstream_version"] != manifest["upstream_version"]:
        return (
            "the drift waiver names qualified version "
            f"{waiver['qualified_upstream_version']}"
        )
    try:
        expiry = date.fromisoformat(waiver["expires"])
    except ValueError:
        return f"the drift waiver expiry {waiver['expires']!r} is not a date"
    if today > expiry:
        return f"the drift waiver expired on {waiver['expires']}"
    return None


def verify_lock_version(root, manifest, today=None):
    """Refuse to qualify a provider the repository does not deploy.

    Renovate moves the lock; the pinned source is reviewed by hand and excluded
    from Renovate, so the two drift apart unless a requalification moves both.
    A recorded, expiring waiver is the only way for the pin to trail the lock.
    """
    locked = lock_version(root, manifest)
    pinned = manifest["upstream_version"]
    if locked == pinned:
        return
    problem = waiver_problem(manifest, locked, today or date.today())
    if problem is None:
        return
    raise SystemExit(
        f"The lock deploys {manifest['provider_address']} {locked} but the pinned "
        f"provider source is {pinned} ({manifest['build_version']}) and {problem}: "
        f"requalify security/provider/manifest.json at {locked} before this gate can pass"
    )


def source_context():
    """Require a verified TLS chain with the strict OpenSSL 3 key policy."""
    if ssl.OPENSSL_VERSION_INFO[0] < 3:
        raise RuntimeError("Source downloads require OpenSSL 3 or newer")
    context = ssl.create_default_context()
    context.minimum_version = max(context.minimum_version, ssl.TLSVersion.TLSv1_2)
    level = max(3, context.security_level)
    ciphers = ":".join(
        item["name"] for item in context.get_ciphers() if item["protocol"] != "TLSv1.3"
    )
    context.set_ciphers(f"{ciphers}:@SECLEVEL={level}")
    if context.security_level < 3:
        raise RuntimeError("Unable to enforce the strict certificate key policy")
    return context


def validate_source_url(url):
    """Keep the unauthenticated pinned archive request on verified GitHub HTTPS."""
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in {"github.com", "codeload.github.com"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in {None, 443}
    ):
        raise ValueError("Source downloads and redirects must use GitHub HTTPS")


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Reject downgrade and off-origin redirects before a new request is sent."""

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        validate_source_url(newurl)
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def download_source(url, destination):
    """Use the same strict policy for the original request and every redirect."""
    validate_source_url(url)
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=source_context()), HTTPSOnlyRedirect()
    )
    with opener.open(url, timeout=60) as response:
        destination.write_bytes(response.read())


def extract_source(archive, destination):
    """Accept only regular files/directories below the extraction root."""
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle.getmembers():
            target = (destination / member.name).resolve()
            if not target.is_relative_to(destination.resolve()):
                raise ValueError("Source archive escapes extraction root")
            if not (member.isfile() or member.isdir()):
                raise ValueError("Source archive contains links or special files")
        bundle.extractall(destination, filter="data")


def clean_environment(root, go):
    """Exclude cloud credentials, operator Go configuration and Terraform options."""
    return {
        "PATH": str(go.parent) + os.pathsep + os.environ.get("PATH", ""),
        "HOME": str(root),
        "TMPDIR": str(root / "tmp"),
        "GOTOOLCHAIN": "local",
        "GOENV": "off",
        "GOWORK": "off",
        "GOPROXY": "https://proxy.golang.org",
        "GOSUMDB": "sum.golang.org",
        "GOPATH": str(root / "gopath"),
        "GOCACHE": str(root / "cache"),
        "GOBIN": str(root / "bin"),
        "CGO_ENABLED": "0",
        "GOTELEMETRY": "off",
        "GOMAXPROCS": "2",
        "GODEBUG": "fips140=on",
    }


def stop_group(process):
    """Terminate the compiler and its children, not only the Go driver."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait()
        return
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    # The driver may exit before a child that ignored SIGTERM. Finish the group.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def unit_test_command(go, packages=None):
    """Keep Account/Access unit tests; only the distinct TestAcc prefix is excluded."""
    return [
        go,
        "test",
        "-p",
        "2",
        "-short",
        "-count=1",
        "-ldflags=-s -w",
        "-skip",
        "^TestAcc($|[A-Z_])",
        *(packages if packages is not None else ["./..."]),
    ]


def run(command, source, environment, log, timeout=3600):
    """Record stage duration without treating a failed stage as qualification."""
    started = time.monotonic()
    succeeded = False
    try:
        _run(command, source, environment, log, timeout)
        succeeded = True
    finally:
        with (log.parent / "stage-timings.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({
                "stage": log.stem,
                "elapsed_seconds": round(time.monotonic() - started, 3),
                "success": succeeded,
            }) + "\n")


def _run(command, source, environment, log, timeout=3600):
    """Retain the complete result and stop on a failed qualification stage."""
    print("Running:", " ".join(map(str, command)), flush=True)
    with log.open("w", encoding="utf-8") as stream:
        process = subprocess.Popen(
            list(map(str, command)),
            cwd=source,
            env=environment,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.monotonic() + timeout
        try:
            with log.open(encoding="utf-8", errors="replace") as progress:
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    try:
                        result = process.wait(timeout=min(10, remaining))
                    except subprocess.TimeoutExpired:
                        print(progress.read(), end="", flush=True)
                        continue
                    print(progress.read(), end="", flush=True)
                    break
        except subprocess.TimeoutExpired:
            stop_group(process)
            raise SystemExit(
                f"Build stage exceeded {timeout} seconds; see {log}"
            ) from None
        except BaseException:
            stop_group(process)
            raise
        if result:
            raise subprocess.CalledProcessError(result, command)


def parse_arguments():
    """Validate explicit standalone, shard, or complete-receipt modes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--go", required=True, type=Path, help="Verified Go 1.27.5 executable"
    )
    parser.add_argument(
        "--output", required=True, type=Path, help="New artifact directory"
    )
    parser.add_argument(
        "--platform",
        choices=("linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64"),
        required=True,
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--scan-only", action="store_true",
        help="Verify pinned source/modules and scan current advisories; emit no binary or test qualification",
    )
    mode.add_argument(
        "--test-shard",
        type=int,
        help="Run only this zero-based unit shard; emit no binary",
    )
    mode.add_argument(
        "--test-receipts",
        type=Path,
        help="Require complete successful shard receipts before building",
    )
    parser.add_argument("--test-shards", type=int, default=1)
    parser.add_argument(
        "--scan-evidence",
        type=Path,
        help="Adopt the shared scan job's evidence for this exact revision instead of scanning again",
    )
    parser.add_argument(
        "--qualification-id",
        help="Exact CI checkout commit shared by all qualification jobs",
    )
    args = parser.parse_args()
    sharded = args.test_shard is not None or args.test_receipts is not None
    if sharded and (
        args.test_shards < 2
        or not re.fullmatch(r"[0-9a-f]{40}", args.qualification_id or "")
    ):
        parser.error(
            "Sharded qualification requires at least two shards and an exact checkout commit"
        )
    if not sharded and (args.test_shards != 1 or args.qualification_id is not None):
        parser.error("Shard metadata requires a shard or complete receipt directory")
    if args.scan_evidence is not None and args.test_shard is None:
        parser.error("Reproduced scan evidence is only usable by a test shard")
    return args


def qualify_tests(go, source, environment, output, args, manifest, actual):
    """Run the full suite, emit one shard receipt, or verify the full receipt set."""
    unit_log = output / "unit-tests.log"
    if args.test_shard is None and args.test_receipts is None:
        run(unit_test_command(go), source, environment, unit_log, timeout=12 * 60 * 60)
        return {}
    run([go, "list", "./..."], source, environment, output / "packages.log")
    packages = checked_inventory(
        sorted((output / "packages.log").read_text().splitlines())
    )
    native = subprocess.check_output(
        [str(go), "env", "GOOS", "GOARCH"],
        cwd=source,
        env=environment,
        text=True,
        timeout=30,
    ).splitlines()
    context = {
        "qualification_id": args.qualification_id,
        "lockfile": lock_digest(ROOT),
        "manifest": manifest,
        "actual_go_version": actual,
        "test_platform": "_".join(native),
        "target_platform": args.platform,
        "scripts": {
            name: digest(Path(__file__).with_name(name))
            for name in ("build_secure_provider.py", "provider_test_shards.py")
        },
        "test_command": [str(item) for item in unit_test_command("go", ["<packages>"])],
    }
    if args.test_shard is not None:
        selected = partition(packages, args.test_shard, args.test_shards)
        run(
            unit_test_command(go, selected),
            source,
            environment,
            unit_log,
            timeout=90 * 60,
        )
        for name, expected in manifest["module_files"].items():
            if digest(source / name) != expected:
                raise SystemExit(
                    f"Tests unexpectedly changed pinned dependencies: {name}"
                )
        write_receipt(
            output, context, packages, args.test_shard, args.test_shards, unit_log
        )
        print(
            f"Passed shard {args.test_shard + 1}/{args.test_shards}; no production binary or full qualification emitted."
        )
        return {}
    summary = reconcile(args.test_receipts, context, packages, args.test_shards)
    (output / "unit-shards.json").write_text(json.dumps(summary, indent=2) + "\n")
    return {"unit_test_shards": summary, "qualification_id": args.qualification_id}


def write_scan_evidence(source, output, manifest, actual, platform):
    """Record a target-platform scan without implying complete qualification."""
    for name, expected in manifest["module_files"].items():
        if digest(source / name) != expected:
            raise SystemExit(f"Scan changed pinned dependencies: {name}")
    evidence = {
        "kind": "source-vulnerability-scan",
        "manifest": manifest,
        "actual_go_version": actual,
        "platform": platform,
        "builder_sha256": digest(Path(__file__)),
        "scan_log_sha256": digest(output / SCAN_LOG),
        "unit_tests_executed": False,
        "binary_emitted": False,
    }
    (output / SCAN_RECORD).write_text(json.dumps(evidence, indent=2) + "\n")
    print("Fresh source vulnerability scan passed; no binary or full qualification emitted.")


def adopt_scan_evidence(directory, output, manifest, actual, platform):
    """Require the shared scan job to have scanned exactly this checkout.

    Symbol-level analysis of the whole provider graph peaks above a hosted runner's
    memory, so one job scans and every shard adopts that evidence. A shard refuses
    evidence from another revision, compiler, platform or builder, because the
    manifest names the pinned source commit and module checksums.
    """
    directory = Path(directory)
    try:
        # The workflow passes this directory as the scan artifact of the same run, and every
        # field below is compared against the pinned manifest before it is trusted.
        evidence = json.loads((directory / SCAN_RECORD).read_text())  # NOSONAR
    except (OSError, ValueError) as error:
        raise SystemExit(f"Shared scan evidence is unreadable: {error}") from error
    expected = {
        "kind": "source-vulnerability-scan",
        "manifest": manifest,
        "actual_go_version": actual,
        "platform": platform,
        "builder_sha256": digest(Path(__file__)),
    }
    for field, value in expected.items():
        if evidence.get(field) != value:
            raise SystemExit(
                f"Shared scan evidence does not describe this checkout: {field}"
            )
    log = directory / SCAN_LOG
    if not log.is_file() or digest(log) != evidence.get("scan_log_sha256"):
        raise SystemExit("Shared scan evidence log is missing or was altered")
    shutil.copyfile(directory / SCAN_RECORD, output / SCAN_RECORD)  # NOSONAR
    shutil.copyfile(log, output / SCAN_LOG)  # NOSONAR
    print("Adopted the shared source vulnerability scan for this exact revision.")


def main():
    """Build and qualify a pinned, explicitly labelled derivative provider."""
    args = parse_arguments()
    go = args.go.resolve(strict=True)
    output = args.output.resolve()
    if output.exists():
        raise SystemExit(
            "Output must be a new directory; existing artifacts are never overwritten"
        )
    pinned = ROOT / "security/provider"
    manifest = json.loads((pinned / "manifest.json").read_text())
    verify_lock_version(ROOT, manifest)
    for name, expected in manifest["module_files"].items():
        if digest(pinned / name) != expected:
            raise SystemExit(f"Pinned module-file checksum mismatch: {name}")
    with tempfile.TemporaryDirectory(prefix="secure-provider-") as temporary:
        temporary = Path(temporary)
        (temporary / "tmp").mkdir()
        environment = clean_environment(temporary, go)
        actual = subprocess.check_output(
            [str(go), "env", "GOVERSION"],
            cwd=temporary,
            env=environment,
            text=True,
            timeout=30,
        ).strip()
        if actual != manifest["go_version"]:
            raise SystemExit(
                f"Expected {manifest['go_version']}, found {actual}; do not infer compiler version from GOTOOLCHAIN"
            )
        output.mkdir(parents=True)
        archive = temporary / "source.tar.gz"
        download_source(manifest["source_url"], archive)
        if digest(archive) != manifest["source_sha256"]:
            raise SystemExit("Upstream source checksum mismatch")
        extract_source(archive, temporary)
        source = temporary / manifest["source_root"]
        for name in manifest["module_files"]:
            shutil.copyfile(pinned / name, source / name)
            shutil.copyfile(pinned / name, output / name)
        shutil.copyfile(source / "LICENSE", output / "UPSTREAM-LICENSE")
        run([go, "mod", "download"], source, environment, output / "download.log")
        run([go, "mod", "verify"], source, environment, output / "modules.log")
        platform_os, platform_arch = args.platform.split("_")
        if args.scan_evidence is not None:
            adopt_scan_evidence(args.scan_evidence, output, manifest, actual, args.platform)
        else:
            run(
                [
                    go,
                    "install",
                    "golang.org/x/vuln/cmd/govulncheck@" + manifest["govulncheck_version"],
                ],
                source,
                environment,
                output / "scanner-install.log",
            )
            target_environment = {
                **environment,
                "GOOS": platform_os,
                "GOARCH": platform_arch,
            }
            run(
                [temporary / "bin/govulncheck", "-show", "traces", "."],
                source,
                target_environment,
                output / SCAN_LOG,
            )
        if args.scan_only:
            write_scan_evidence(source, output, manifest, actual, args.platform)
            return
        test_evidence = qualify_tests(
            go, source, environment, output, args, manifest, actual
        )
        if args.test_shard is not None:
            return
        binary = output / manifest["binary_name"]
        run(
            [
                go,
                "build",
                "-p",
                "2",
                "-mod=readonly",
                "-trimpath",
                "-buildvcs=false",
                "-ldflags=-s -w -X main.version=" + manifest["build_version"],
                "-o",
                binary,
                ".",
            ],
            source,
            target_environment,
            output / "build.log",
        )
        run(
            [go, "version", "-m", binary],
            source,
            environment,
            output / "binary-metadata.log",
        )
        metadata = (output / "binary-metadata.log").read_text()
        if manifest["go_version"] not in metadata.splitlines()[0]:
            raise SystemExit("Built executable does not report the qualified compiler")
        for name, expected in manifest["module_files"].items():
            if digest(source / name) != expected:
                raise SystemExit(
                    f"Build unexpectedly changed pinned dependencies: {name}"
                )
        provenance = {
            **manifest,
            "platform": args.platform,
            "actual_go_version": actual,
            "binary_sha256": digest(binary),
            "qualification": "source scan and upstream short non-acceptance test command passed (upstream skips retained); transport calibration still required",
        }
        provenance.update(test_evidence)
        (output / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
    print(
        f"Built disclosed derivative in {output}; not installed. Run the real TLS tests before use."
    )


if __name__ == "__main__":
    main()
