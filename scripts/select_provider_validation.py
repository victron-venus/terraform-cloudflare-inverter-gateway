#!/usr/bin/env python3
"""Reuse a recent complete qualification of the same pinned provider inputs.

The shard work is a function of the pinned provider inputs, not of the commit
that carries them: manifest and its module-file digests, the builder and
partitioner scripts, the recorded test command and the platform. ``verify_receipts``
compares exactly those values against this checkout before any evidence is
reused, so a qualification transfers only when the work would be identical.
A manual dispatch always qualifies again.
"""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile

from build_secure_provider import LOCKFILE, lock_digest, unit_test_command, verify_lock_version
from provider_test_shards import checked_inventory, reconcile

ROOT = Path(__file__).resolve().parents[1]
MAX_AGE = timedelta(days=7)
MAX_ARCHIVE = 4 * 1024 * 1024
MAX_EXPANDED = 32 * 1024 * 1024
MAX_CANDIDATES = 5
FORCED = {"workflow_dispatch"}
WORKFLOW = ".github/workflows/quality-gate.yml"


def github(endpoint, binary=False):
    """Use gh's authenticated redirect handling without printing credentials."""
    result = subprocess.run(
        ["gh", "api", "--hostname", "github.com", endpoint],
        capture_output=True, check=True, timeout=60,
    )
    return result.stdout if binary else json.loads(result.stdout)


def pages(endpoint, field):
    """Bound pagination; incomplete or ambiguous evidence is never reused."""
    values = []
    separator = "&" if "?" in endpoint else "?"
    for page in range(1, 21):
        data = github(f"{endpoint}{separator}per_page=100&page={page}")
        batch = data[field]
        values.extend(batch)
        if len(batch) < 100:
            return values
    raise ValueError("Qualification evidence exceeds pagination bound")


def trusted_run(run, repository, now):
    """Require fresh same-repository default-branch push/manual qualification."""
    created = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    return (
        run["status"] == "completed" and run["conclusion"] == "success"
        and run["event"] in {"push", "workflow_dispatch"}
        and run["head_branch"] == "main"
        and run["repository"]["full_name"] == repository
        and run["head_repository"]["full_name"] == repository
        and run["path"].split("@")[0] == WORKFLOW
        and timedelta(0) <= now - created <= MAX_AGE
    )


def complete_jobs(jobs):
    """A skipped, duplicated or missing shard cannot authorize reuse."""
    names = [f"check-0 / Provider unit tests / shard {i}" for i in range(16)]
    names += ["check-0 / Repository validation", "CI gate"]
    counts = Counter(job["name"] for job in jobs)
    return all(
        counts[name] == 1 and any(
            job["name"] == name and job["status"] == "completed"
            and job["conclusion"] == "success" for job in jobs
        ) for name in names
    )


def archive_files(artifact, run, repository):
    """Verify the immutable artifact bytes and read bounded regular members only."""
    owner = artifact["workflow_run"]
    if (
        artifact["expired"] or not 0 < artifact["size_in_bytes"] <= MAX_ARCHIVE
        or owner["id"] != run["id"] or owner["head_sha"] != run["head_sha"]
        or owner["head_branch"] != "main"
        or owner["repository_id"] != run["repository"]["id"]
        or owner["head_repository_id"] != run["repository"]["id"]
    ):
        raise ValueError("Artifact does not belong to the trusted qualification")
    digest = artifact.get("digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("Artifact has no integrity digest")
    content = github(
        f"repos/{repository}/actions/artifacts/{artifact['id']}/zip", binary=True,
    )
    if len(content) > MAX_ARCHIVE or "sha256:" + hashlib.sha256(content).hexdigest() != digest:
        raise ValueError("Qualification artifact digest mismatch")
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        members = archive.infolist()
        if (
            len(members) > 100 or len({m.filename for m in members}) != len(members)
            or sum(m.file_size for m in members) > MAX_EXPANDED
            or any(m.is_dir() or "/" in m.filename or "\\" in m.filename
                   or m.filename in {".", ".."}
                   or ((m.external_attr >> 16) & 0o170000) not in {0, 0o100000}
                   for m in members)
        ):
            raise ValueError("Ambiguous or unsafe qualification archive")
        return {m.filename: archive.read(m) for m in members}


def verify_receipts(artifacts, run, repository, root=ROOT):
    """Reconcile hashed logs against current pinned source and script inputs."""
    expected = {"cloudflare-provider-qualification"}
    expected.update(f"provider-unit-receipt-{i}" for i in range(16))
    selected = [a for a in artifacts if a["name"] in expected]
    if Counter(a["name"] for a in selected) != Counter(expected):
        raise ValueError("Missing or ambiguous qualification artifacts")
    records = {a["name"]: archive_files(a, run, repository) for a in selected}
    final = records["cloudflare-provider-qualification"]
    manifest = json.loads((root / "security/provider/manifest.json").read_text())
    provenance = json.loads(final["provenance.json"])
    if (
        any(provenance.get(k) != value for k, value in manifest.items())
        or provenance.get("qualification_id") != run["head_sha"]
        or provenance.get("platform") != "linux_amd64"
        or provenance.get("actual_go_version") != manifest["go_version"]
        or not re.fullmatch(r"[0-9a-f]{64}", provenance.get("binary_sha256", ""))
    ):
        raise ValueError("Qualification manifest or toolchain changed")
    for name, digest in manifest["module_files"].items():
        if (
            hashlib.sha256((root / "security/provider" / name).read_bytes()).hexdigest() != digest
            or hashlib.sha256(final[name]).hexdigest() != digest
        ):
            raise ValueError("Qualified module inputs changed")
    packages = checked_inventory(sorted(final["packages.log"].decode().splitlines()))
    context = {
        "qualification_id": run["head_sha"], "lockfile": lock_digest(root),
        "manifest": manifest,
        "actual_go_version": manifest["go_version"],
        "test_platform": "linux_amd64", "target_platform": "linux_amd64",
        "scripts": {name: hashlib.sha256((root / "scripts" / name).read_bytes()).hexdigest()
                    for name in ("build_secure_provider.py", "provider_test_shards.py")},
        "test_command": unit_test_command("go", ["<packages>"]),
    }
    with tempfile.TemporaryDirectory(prefix="provider-receipts-") as temporary:
        directory = Path(temporary)
        for index in range(16):
            for suffix in ("json", "log"):
                name = f"shard-{index}.{suffix}"
                (directory / name).write_bytes(records[f"provider-unit-receipt-{index}"][name])
        summary = reconcile(directory, context, packages, 16)
    if summary != json.loads(final["unit-shards.json"]) or summary != provenance["unit_test_shards"]:
        raise ValueError("Final qualification disagrees with the shard receipts")
    return summary


def qualified_run(repository, now):
    """Return the newest complete qualification of the current pinned inputs.

    Only a run that compiled and tested every shard itself can qualify another
    run: a run that adopted another run's receipts has skipped shard jobs, so it
    fails ``complete_jobs`` and never becomes evidence. Verification runs against
    this checkout, so any change to the pinned inputs selects full validation.
    """
    # One page of default-branch successes covers far more than MAX_AGE of weekly
    # pushes; a shorter page means the history is already exhausted.
    runs = github(
        f"repos/{repository}/actions/workflows/quality-gate.yml/runs?branch=main&status=success&per_page=100"
    )["workflow_runs"]
    candidates = sorted(
        (run for run in runs if trusted_run(run, repository, now)),
        key=lambda run: run["id"], reverse=True,
    )[:MAX_CANDIDATES]
    for run in candidates:
        jobs = pages(f"repos/{repository}/actions/runs/{run['id']}/jobs?filter=latest", "jobs")
        if not complete_jobs(jobs):
            continue
        artifacts = pages(f"repos/{repository}/actions/runs/{run['id']}/artifacts", "artifacts")
        return run, verify_receipts(artifacts, run, repository)
    return None, None


def select(repository, sha, event, now=None):
    """API errors and absent, old or mismatched evidence conservatively select full."""
    fallback = {"mode": "full", "reason": "Full qualification required", "source_sha": sha}
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Expected an exact GitHub repository and source commit")
    if not (ROOT / LOCKFILE).is_file():
        raise ValueError(f"Commit {LOCKFILE}; a repository without a lock cannot be qualified")
    verify_lock_version(ROOT, json.loads((ROOT / "security/provider/manifest.json").read_text()))
    now = now or datetime.now(timezone.utc)
    if event in FORCED:
        return {**fallback, "reason": "Manual dispatch qualifies the pinned inputs now"}
    try:
        run, summary = qualified_run(repository, now)
        if run is None:
            return fallback
        return {
            # The scheduled run only needs the fresh advisory scan; every other
            # trigger still validates the repository against the reused receipts.
            "mode": "scan" if event == "schedule" else "reuse",
            "reason": "Recent full qualification of these pinned provider inputs verified",
            "source_sha": sha, "qualified_run_id": run["id"],
            "qualified_sha": run["head_sha"],
            "qualified_at": run["created_at"], "max_age_days": MAX_AGE.days,
            "inventory_sha256": summary["inventory_sha256"],
        }
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile):
        return {**fallback, "reason": "Qualification evidence unavailable or invalid"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = select(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"],
                    os.environ["GITHUB_EVENT_NAME"])
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
    if path := os.environ.get("GITHUB_OUTPUT"):
        with open(path, "a", encoding="utf-8") as stream:
            stream.write(f"mode={result['mode']}\n")
            for name in ("qualified_run_id", "qualified_sha"):
                if name in result:
                    stream.write(f"{name}={result[name]}\n")
    print(result["reason"])


if __name__ == "__main__":
    main()
