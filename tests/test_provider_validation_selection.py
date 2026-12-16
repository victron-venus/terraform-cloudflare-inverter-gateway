"""Recent complete receipts of the same pinned inputs may save the shard matrix."""

from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_secure_provider import MODULE as BUILD

LOCKFILE = BUILD.LOCKFILE
from provider_test_shards import partition, reconcile, write_receipt
import select_provider_validation as SELECT

NOW = datetime(2026, 11, 2, tzinfo=timezone.utc)
SHA = "a" * 40
REPO = "fixture/provider"


def run_fixture():
    return {"id": 123, "status": "completed", "conclusion": "success",
            "event": "push", "head_sha": SHA, "head_branch": "main",
            "repository": {"id": 7, "full_name": REPO},
            "head_repository": {"id": 7, "full_name": REPO},
            "path": SELECT.WORKFLOW, "created_at": "2026-11-01T00:00:00Z"}


def jobs_fixture(conclusion="success"):
    names = [f"check-0 / Provider unit tests / shard {i}" for i in range(16)]
    names += ["check-0 / Repository validation", "CI gate"]
    return [{"name": name, "status": "completed", "conclusion": conclusion} for name in names]


def pages_fixture(runs, jobs=None, artifacts=("fixture",), by_run=None):
    """Serve the run listing and the per-run endpoints the selector reads."""
    def pages(endpoint, field):
        if field == "jobs":
            if by_run is not None:
                return by_run[int(endpoint.split("/runs/")[1].split("/")[0])]["jobs"]
            return jobs_fixture() if jobs is None else jobs
        return list(artifacts)
    return pages


def github_fixture(runs):
    """Answer the run listing; the selector reads only one page of it."""
    return lambda endpoint: {"workflow_runs": list(runs)}


def archive_fixture(entries):
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        for name, data in entries:
            archive.writestr(name, data)
    body = content.getvalue()
    metadata = {"id": 456, "expired": False, "size_in_bytes": len(body),
                "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
                "workflow_run": {"id": 123, "head_sha": SHA, "head_branch": "main",
                                 "repository_id": 7, "head_repository_id": 7}}
    return metadata, body


class SelectionTests(unittest.TestCase):
    def setUp(self):
        # The pinned source and the lock are reconciled by a dedicated test below;
        # every other test here exercises the selection chain behind that guard.
        patcher = patch.object(SELECT, "verify_lock_version")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_trusted_run_requires_repository_event_branch_age_and_workflow(self):
        self.assertTrue(SELECT.trusted_run(run_fixture(), REPO, NOW))
        changed_commit = run_fixture()
        changed_commit["head_sha"] = "b" * 40
        self.assertTrue(SELECT.trusted_run(changed_commit, REPO, NOW),
                        "another commit is trusted only because its inputs are verified separately")
        mutations = [("head_branch", "feature"),
                     ("event", "pull_request"), ("event", "schedule"),
                     ("conclusion", "failure"), ("status", "in_progress"),
                     ("path", ".github/workflows/other.yml"),
                     ("repository", {"full_name": "outside/fork"}),
                     ("head_repository", {"full_name": "outside/fork"}),
                     ("created_at", (NOW - timedelta(days=7, seconds=1)).isoformat()),
                     ("created_at", (NOW + timedelta(seconds=1)).isoformat())]
        for key, value in mutations:
            run = run_fixture()
            run[key] = value
            with self.subTest(key=key, value=value):
                self.assertFalse(SELECT.trusted_run(run, REPO, NOW))

    def test_complete_jobs_rejects_missing_duplicate_skipped_cancelled_and_incomplete(self):
        self.assertTrue(SELECT.complete_jobs(jobs_fixture()))
        for change in ("missing", "duplicate", "skipped", "cancelled", "failure", "in_progress"):
            jobs = jobs_fixture()
            if change == "missing":
                jobs.pop()
            elif change == "duplicate":
                jobs.append(deepcopy(jobs[0]))
            elif change == "in_progress":
                jobs[0]["status"] = change
            else:
                jobs[0]["conclusion"] = change
            with self.subTest(change=change):
                self.assertFalse(SELECT.complete_jobs(jobs))

    def test_every_trigger_reuses_a_verified_qualification_of_the_same_inputs(self):
        with patch.object(SELECT, "github", side_effect=github_fixture([run_fixture()])), \
                patch.object(SELECT, "pages", side_effect=pages_fixture([run_fixture()])), \
                patch.object(SELECT, "verify_receipts",
                             return_value={"inventory_sha256": "c" * 64}) as verify:
            for event in ("push", "pull_request", "merge_group"):
                with self.subTest(event=event):
                    result = SELECT.select(REPO, SHA, event, NOW)
                    self.assertEqual(result["mode"], "reuse")
                    self.assertEqual(result["qualified_run_id"], 123)
                    self.assertEqual(result["qualified_sha"], SHA)
                    self.assertEqual(result["max_age_days"], 7)
            self.assertEqual(verify.call_count, 3)

    def test_a_repository_without_a_committed_lock_fails_loudly(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(SELECT, "ROOT", Path(directory)), \
                patch.object(SELECT, "github") as api:
            for event in ("push", "pull_request", "schedule", "workflow_dispatch"):
                with self.subTest(event=event), self.assertRaisesRegex(ValueError, LOCKFILE):
                    SELECT.select(REPO, SHA, event, NOW)
            api.assert_not_called()

    def test_a_lock_that_disagrees_with_the_pinned_source_fails_loudly(self):
        manifest = {"provider_address": "registry.terraform.io/cloudflare/cloudflare",
                    "upstream_version": "5.24.0", "build_version": "5.24.0-openssf.4"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / LOCKFILE
            lock.write_text(
                'provider "registry.terraform.io/cloudflare/cloudflare" {\n'
                '  version     = "5.30.0"\n  hashes = [\n    "h1:abc=",\n  ]\n}\n'
            )
            self.assertEqual(BUILD.lock_version(root, manifest), "5.30.0")
            with self.assertRaisesRegex(SystemExit, "5.30.0.*5.24.0|5.24.0.*5.30.0"):
                BUILD.verify_lock_version(root, manifest)
            lock.write_text(
                'provider "registry.terraform.io/cloudflare/cloudflare" {\n'
                '  version     = "5.24.0"\n}\n'
            )
            BUILD.verify_lock_version(root, manifest)
            lock.write_text('provider "registry.terraform.io/hashicorp/local" {\n  version = "2.9.1"\n}\n')
            with self.assertRaisesRegex(SystemExit, "records no version"):
                BUILD.verify_lock_version(root, manifest)

    def test_a_recorded_waiver_allows_the_pin_to_trail_the_lock(self):
        manifest = {
            "provider_address": "registry.terraform.io/cloudflare/cloudflare",
            "upstream_version": "5.28.1", "build_version": "5.28.1-openssf.1",
            "drift_waiver": {
                "deployed_lock_version": "5.30.0",
                "qualified_upstream_version": "5.28.1",
                "blocking_test": "TestLoadBalancerRemovedConfigurationResetsAPIDefaults",
                "blocking_assertion": "ttl expected \"30\", got \"120\"",
                "expires": "2027-01-16",
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / LOCKFILE
            lock.write_text(
                'provider "registry.terraform.io/cloudflare/cloudflare" {\n  version = "5.30.0"\n}\n')
            BUILD.verify_lock_version(root, manifest, date(2026, 12, 16))
            with self.assertRaisesRegex(SystemExit, "expired"):
                BUILD.verify_lock_version(root, manifest, date(2027, 1, 17))
            for field in ("deployed_lock_version", "qualified_upstream_version",
                          "blocking_test", "blocking_assertion", "expires"):
                broken = {**manifest, "drift_waiver": {**manifest["drift_waiver"]}}
                broken["drift_waiver"][field] = ""
                with self.subTest(missing=field), self.assertRaisesRegex(SystemExit, "missing"):
                    BUILD.verify_lock_version(root, broken, date(2026, 12, 16))
            for field, value, reason in (
                ("deployed_lock_version", "5.29.0", "names lock version"),
                ("qualified_upstream_version", "5.29.0", "names qualified version"),
                ("expires", "next-week", "is not a date"),
            ):
                broken = {**manifest, "drift_waiver": {**manifest["drift_waiver"], field: value}}
                with self.subTest(invalid=field), self.assertRaisesRegex(SystemExit, reason):
                    BUILD.verify_lock_version(root, broken, date(2026, 12, 16))
            lock.write_text(
                'provider "registry.terraform.io/cloudflare/cloudflare" {\n  version = "5.28.1"\n}\n')
            no_waiver = {k: v for k, v in manifest.items() if k != "drift_waiver"}
            BUILD.verify_lock_version(root, no_waiver, date(2028, 1, 1))

    def test_select_refuses_a_lock_that_disagrees_with_the_pinned_source(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(SELECT, "ROOT", Path(directory)), \
                patch.object(SELECT, "verify_lock_version", BUILD.verify_lock_version), \
                patch.object(SELECT, "github") as api:
            root = Path(directory)
            (root / "security/provider").mkdir(parents=True)
            (root / "security/provider/manifest.json").write_text(json.dumps({
                "provider_address": "registry.terraform.io/cloudflare/cloudflare",
                "upstream_version": "5.24.0", "build_version": "5.24.0-openssf.4"}))
            (root / LOCKFILE).write_text(
                'provider "registry.terraform.io/cloudflare/cloudflare" {\n  version = "5.30.0"\n}\n')
            for event in ("push", "pull_request", "schedule", "workflow_dispatch"):
                with self.subTest(event=event), self.assertRaisesRegex(SystemExit, "5.30.0"):
                    SELECT.select(REPO, SHA, event, NOW)
            api.assert_not_called()

    def test_manual_dispatch_always_qualifies_now(self):
        with patch.object(SELECT, "github", side_effect=github_fixture([run_fixture()])), \
                patch.object(SELECT, "pages", side_effect=pages_fixture([run_fixture()])), \
                patch.object(SELECT, "verify_receipts",
                             return_value={"inventory_sha256": "c" * 64}) as verify:
            self.assertEqual(SELECT.select(REPO, SHA, "workflow_dispatch", NOW)["mode"], "full")
            verify.assert_not_called()

    def test_schedule_keeps_the_scan_only_path(self):
        with patch.object(SELECT, "github", side_effect=github_fixture([run_fixture()])), \
                patch.object(SELECT, "pages", side_effect=pages_fixture([run_fixture()])), \
                patch.object(SELECT, "verify_receipts",
                             return_value={"inventory_sha256": "c" * 64}):
            self.assertEqual(SELECT.select(REPO, SHA, "schedule", NOW)["mode"], "scan")

    def test_absent_unverifiable_or_exhausted_evidence_requires_full(self):
        for pages in (pages_fixture([]), pages_fixture([run_fixture()], jobs=jobs_fixture("skipped"))):
            with patch.object(SELECT, "pages", side_effect=pages), \
                    patch.object(SELECT, "verify_receipts",
                                 return_value={"inventory_sha256": "c" * 64}) as verify:
                for event in ("push", "pull_request", "schedule"):
                    with self.subTest(event=event):
                        self.assertEqual(SELECT.select(REPO, SHA, event, NOW)["mode"], "full")
                verify.assert_not_called()
        for error in (OSError(), ValueError(), KeyError(), subprocess.TimeoutExpired("gh", 60)):
            with patch.object(SELECT, "pages", side_effect=error):
                for event in ("push", "pull_request", "schedule"):
                    with self.subTest(event=event, error=type(error).__name__):
                        self.assertEqual(SELECT.select(REPO, SHA, event, NOW)["mode"], "full")

    def test_invalid_receipts_never_fall_back_to_an_older_success(self):
        older = run_fixture()
        older["id"] = 122
        with patch.object(SELECT, "github",
                          side_effect=github_fixture([run_fixture(), older])), \
                patch.object(SELECT, "pages", side_effect=pages_fixture([run_fixture(), older])), \
                patch.object(SELECT, "verify_receipts",
                             side_effect=ValueError("changed receipt")) as verify:
            self.assertEqual(SELECT.select(REPO, SHA, "push", NOW)["mode"], "full")
            self.assertEqual(verify.call_count, 1)

    def test_a_run_that_adopted_receipts_never_qualifies_another_run(self):
        adopted = run_fixture()
        adopted["id"] = 124
        older = run_fixture()
        older["id"] = 122
        served = {124: {"jobs": jobs_fixture("skipped")}, 122: {"jobs": jobs_fixture()}}
        with patch.object(SELECT, "github", side_effect=github_fixture([adopted, older])), \
                patch.object(SELECT, "pages",
                          side_effect=pages_fixture([adopted, older], by_run=served)), \
                patch.object(SELECT, "verify_receipts",
                             return_value={"inventory_sha256": "c" * 64}) as verify:
            result = SELECT.select(REPO, SHA, "pull_request", NOW)
            self.assertEqual(result["mode"], "reuse")
            self.assertEqual(result["qualified_run_id"], 122)
            self.assertEqual(verify.call_args[0][1]["id"], 122)

    def test_selection_publishes_the_reused_run_for_the_validation_job(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "decision.json"
            for name in ("select_provider_validation.py", "provider_test_shards.py"):
                (Path(directory) / name).write_text("fixture")
            github_output = Path(directory) / "output"
            with patch.object(SELECT, "select", return_value={
                    "mode": "reuse", "reason": "reused", "source_sha": SHA,
                    "qualified_run_id": 123, "qualified_sha": SHA}):
                with patch.dict(os.environ, {
                        "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": SHA,
                        "GITHUB_EVENT_NAME": "push",
                        "GITHUB_OUTPUT": str(github_output)}, clear=True):
                    with patch.object(sys, "argv", ["select", "--output", str(output)]):
                        SELECT.main()
            written = github_output.read_text().splitlines()
            self.assertEqual(written, ["mode=reuse", "qualified_run_id=123",
                                       f"qualified_sha={SHA}"])

    def test_artifact_digest_ownership_expiration_and_member_safety(self):
        run = run_fixture()
        metadata, body = archive_fixture([("receipt.json", b"{}")])
        with patch.object(SELECT, "github", return_value=body):
            self.assertEqual(SELECT.archive_files(metadata, run, REPO), {"receipt.json": b"{}"})
            for key, value in (("expired", True), ("size_in_bytes", SELECT.MAX_ARCHIVE + 1),
                               ("digest", "sha256:" + "0" * 64)):
                broken = {**metadata, key: value}
                with self.subTest(key=key), self.assertRaises(ValueError):
                    SELECT.archive_files(broken, run, REPO)
            for key in ("id", "head_sha", "head_branch", "repository_id", "head_repository_id"):
                broken = deepcopy(metadata)
                broken["workflow_run"][key] = "outside"
                with self.subTest(key=key), self.assertRaises(ValueError):
                    SELECT.archive_files(broken, run, REPO)
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        for entries in ([('../escape', b'x')], [('nested/file', b'x')], [('..', b'x')],
                        [('file', b'x'), ('file', b'y')], [(link, b'target')]):
            metadata, body = archive_fixture(entries)
            with patch.object(SELECT, "github", return_value=body), self.assertRaises(ValueError):
                SELECT.archive_files(metadata, run, REPO)

    def test_real_receipt_reconciliation_and_tampered_inputs(self):
        run = run_fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pin = root / "security/provider"
            pin.mkdir(parents=True)
            scripts = root / "scripts"
            scripts.mkdir()
            for name in ("go.mod", "go.sum"):
                (pin / name).write_text("pinned " + name)
            lock = root / LOCKFILE
            lock.write_text('provider "registry.terraform.io/cloudflare/cloudflare" {}\n')
            manifest = {"go_version": "go1.27.3", "source_sha256": "d" * 64,
                        "module_files": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in pin.iterdir()}}
            (pin / "manifest.json").write_text(json.dumps(manifest))
            for name in ("build_secure_provider.py", "provider_test_shards.py"):
                (scripts / name).write_text("fixture " + name)
            context = {"qualification_id": SHA, "manifest": manifest,
                       "lockfile": hashlib.sha256(lock.read_bytes()).hexdigest(),
                       "actual_go_version": manifest["go_version"],
                       "test_platform": "linux_amd64", "target_platform": "linux_amd64",
                       "scripts": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in scripts.iterdir()},
                       "test_command": BUILD.unit_test_command("go", ["<packages>"])}
            packages = ["fixture"] + [f"fixture/p{i:02}" for i in range(16)]
            receipts = root / "receipts"
            receipts.mkdir()
            records = {}
            for index in range(16):
                log = receipts / "test.log"
                log.write_text("".join(f"ok\t{name}\t0.001s\n" for name in partition(packages, index, 16)))
                write_receipt(receipts, context, packages, index, 16, log)
                records[f"provider-unit-receipt-{index}"] = {
                    f"shard-{index}.{suffix}": (receipts / f"shard-{index}.{suffix}").read_bytes()
                    for suffix in ("json", "log")}
            summary = reconcile(receipts, context, packages, 16)
            provenance = {**manifest, "qualification_id": SHA, "platform": "linux_amd64",
                          "actual_go_version": manifest["go_version"], "binary_sha256": "e" * 64,
                          "unit_test_shards": summary}
            records["cloudflare-provider-qualification"] = {
                "provenance.json": json.dumps(provenance).encode(),
                "unit-shards.json": json.dumps(summary).encode(),
                "packages.log": "\n".join(packages).encode(),
                **{name: (pin / name).read_bytes() for name in ("go.mod", "go.sum")}}
            artifacts = [{"name": name} for name in records]
            with patch.object(SELECT, "archive_files", side_effect=lambda artifact, *_: records[artifact["name"]]):
                self.assertEqual(SELECT.verify_receipts(artifacts, run, REPO, root), summary)
                for changed in (artifacts[:-1], artifacts + [artifacts[0]]):
                    with self.assertRaises(ValueError):
                        SELECT.verify_receipts(changed, run, REPO, root)
                original = records["provider-unit-receipt-0"]["shard-0.log"]
                records["provider-unit-receipt-0"]["shard-0.log"] = b"tampered"
                with self.assertRaises(ValueError):
                    SELECT.verify_receipts(artifacts, run, REPO, root)
                records["provider-unit-receipt-0"]["shard-0.log"] = original
                (scripts / "build_secure_provider.py").write_text("changed builder")
                with self.assertRaises(ValueError):
                    SELECT.verify_receipts(artifacts, run, REPO, root)
                (scripts / "build_secure_provider.py").write_text("fixture build_secure_provider.py")
                lock.write_text('provider "registry.terraform.io/cloudflare/cloudflare" { version = "5.31.0" }\n')
                with self.assertRaises(ValueError):
                    SELECT.verify_receipts(artifacts, run, REPO, root)
                lock.unlink()
                with self.assertRaises(SystemExit):
                    SELECT.verify_receipts(artifacts, run, REPO, root)


if __name__ == "__main__":
    unittest.main()
