"""Full inventory coverage and fail-closed CI receipt aggregation."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

from test_secure_provider import MODULE as BUILD
from provider_test_shards import partition, receipt_directory, reconcile, write_receipt


class ProviderShardTests(unittest.TestCase):
    def make_receipts(self, root):
        packages = ["fixture", "fixture/a", "fixture/b", "fixture/c", "fixture/d"]
        context = {"source": "pinned", "compiler": "go1.27.2", "commit": "a" * 40}
        for index in range(3):
            log = root / "test.log"
            log.write_text(
                "".join(
                    f"ok\t{name}\t0.001s\n" for name in partition(packages, index, 3)
                )
            )
            write_receipt(root, context, packages, index, 3, log)
        return context, packages

    def test_relative_receipts_directory_escaping_workdir_is_rejected(self):
        with self.assertRaises(ValueError):
            receipt_directory(Path("..") / "provider-receipts")

    def test_exact_union_with_no_test_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context, packages = self.make_receipts(root)
            summary = reconcile(root, context, packages, 3)
            self.assertEqual(summary["packages"], len(packages))
            self.assertEqual(len(summary["shards"]), 3)

    def test_missing_extra_failed_cross_input_and_duplicate_assignment_rejected(self):
        for mutation in (
            "missing",
            "extra",
            "failed",
            "skipped",
            "context",
            "inventory",
            "duplicate",
            "log",
        ):
            with (
                self.subTest(mutation=mutation),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                context, packages = self.make_receipts(root)
                path = root / "shard-1.json"
                receipt = json.loads(path.read_text())
                if mutation == "missing":
                    path.unlink()
                elif mutation == "extra":
                    shutil.copyfile(path, root / "shard-8.json")
                elif mutation == "log":
                    (root / "shard-1.log").write_text("ok\tfixture/a\t0.001s\n")
                else:
                    if mutation in ("failed", "skipped"):
                        receipt["result"] = mutation
                    elif mutation == "context":
                        receipt["context"]["compiler"] = "go1.26.1"
                    elif mutation == "inventory":
                        receipt["inventory"] = packages[:-1]
                    elif mutation == "duplicate":
                        receipt["packages"] = partition(packages, 0, 3)
                    path.write_text(json.dumps(receipt))
                with self.assertRaises(ValueError):
                    reconcile(root, context, packages, 3)

    def test_empty_duplicate_and_option_like_inventory_rejected(self):
        for packages in ([], ["a", "a"], ["-run=Safe"], ["a/../b"], ["b", "a"]):
            with self.subTest(packages=packages), self.assertRaises(ValueError):
                partition(packages, 0, 2)
        with self.assertRaises(ValueError):
            partition(["a"], 0, 2)

    def test_success_receipt_requires_every_package_result(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "test.log"
            log.write_text("ok\tfixture/a\t0.001s\n")
            with self.assertRaises(ValueError):
                write_receipt(root, {}, ["fixture/a", "fixture/b"], 0, 1, log)
            self.assertFalse((root / "shard-0.json").exists())

    def test_real_go_shards_cover_all_packages_and_preserve_test_filter(self):
        go = shutil.which("go")
        if not go:
            self.skipTest("Go required for real package execution")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module fixture\n\ngo 1.23\n")
            (root / "root.go").write_text("package fixture\n")
            for index in range(16):
                package = root / f"p{index}"
                package.mkdir()
                (package / "unit_test.go").write_text(
                    'package sample\nimport("testing";"os")\n'
                    'func TestAccount(t *testing.T) { if err := os.WriteFile("ran", []byte("yes"),0600); err != nil { t.Fatal(err) } }\n'
                    'func TestAccNetwork(t *testing.T) { t.Fatal("acceptance must stay excluded") }\n'
                )
            environment = {
                **os.environ,
                "GOWORK": "off",
                "GOENV": "off",
                "GOTOOLCHAIN": "local",
                "CGO_ENABLED": "0",
                "GOMAXPROCS": "2",
            }
            packages = sorted(
                subprocess.check_output(
                    [go, "list", "./..."], cwd=root, env=environment, text=True
                ).splitlines()
            )
            self.assertEqual(len(packages), 17)
            receipts = root / "receipts"
            receipts.mkdir()
            for index in range(16):
                selected = partition(packages, index, 16)
                result = subprocess.run(
                    BUILD.unit_test_command(go, selected),
                    cwd=root,
                    env=environment,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                log = receipts / "current.log"
                log.write_text(result.stdout + result.stderr)
                write_receipt(receipts, {"fixture": True}, packages, index, 16, log)
            summary = reconcile(receipts, {"fixture": True}, packages, 16)
            self.assertEqual(summary["packages"], 17)
            for index in range(16):
                self.assertEqual((root / f"p{index}" / "ran").read_text(), "yes")

    def test_workflow_requires_all_shards_before_production_and_transport(self):
        workflow = yaml.safe_load(
            (Path(__file__).parents[1] / ".github/workflows/validate.yml").read_text()
        )
        shards = workflow["jobs"]["provider_unit_tests"]
        final = workflow["jobs"]["validate"]
        self.assertEqual(shards["strategy"]["matrix"]["shard"], list(range(16)))
        self.assertFalse(shards["strategy"]["fail-fast"])
        self.assertEqual(shards["timeout-minutes"], 110)
        shard_command = next(
            step["run"] for step in shards["steps"]
            if step.get("name") == "Test exact provider package partition"
        )
        self.assertIn("--test-shards 16", shard_command)
        self.assertIn("--scan-evidence", shard_command)
        self.assertEqual(
            final["needs"], ["placement", "select", "provider_scan", "provider_unit_tests"]
        )
        self.assertEqual(shards["needs"], ["placement", "select", "provider_scan"])
        self.assertEqual(shards["strategy"]["max-parallel"], 4)
        self.assertIn("needs.select.outputs.mode == 'full'", shards["if"])
        self.assertIn("needs.select.outputs.mode != 'scan'", final["if"])
        scan = workflow["jobs"]["provider_scan"]
        # The advisory scan is the part that goes stale, so it runs on every trigger.
        self.assertNotIn("if", scan)
        self.assertTrue(any("--scan-only" in step.get("run", "") for step in scan["steps"]))
        adopted = next(
            step for step in shards["steps"]
            if step.get("name") == "Adopt the shared scan of this exact revision"
        )
        self.assertEqual(adopted["with"]["name"], "provider-fresh-scan")

        def guard(command, variables):
            return subprocess.run(
                ["bash", "-c", command],
                env={**os.environ, **variables},
                check=False,
            ).returncode == 0

        guards = {
            step["name"]: (step["env"], step["run"])
            for step in final["steps"]
            if step.get("name", "").startswith("Require ")
        }
        self.assertEqual(
            sorted(guards), ["Require every provider test shard to succeed",
                             "Require the shared scan to succeed"],
        )
        (scan_env, scan_command) = guards["Require the shared scan to succeed"]
        self.assertEqual(sorted(scan_env), ["SCAN_RESULT"])
        for result in ("success", "failure", "cancelled", "skipped", ""):
            self.assertEqual(guard(scan_command, {**scan_env, "SCAN_RESULT": result}),
                             result == "success")
        (shard_env, shard_command) = guards["Require every provider test shard to succeed"]
        self.assertEqual(sorted(shard_env), ["SELECTION", "SHARDS", "UNIT_RESULT"])
        for selection, shards_state, accepted in (
            ("full", "enabled", {"success"}),
            ("reuse", "enabled", {"skipped"}),
            ("scan", "enabled", {"skipped"}),
            # The temporary stand-down accepts `skipped` as well as `success`, and
            # it accepts `skipped` only while the switch says the shards are off: a
            # reworked switch cannot turn a missing shard into a pass.
            ("full", "disabled", {"success", "skipped"}),
            ("reuse", "disabled", {"skipped"}),
        ):
            for result in ("success", "failure", "cancelled", "skipped", ""):
                self.assertEqual(
                    guard(
                        shard_command,
                        {
                            **shard_env,
                            "SELECTION": selection,
                            "SHARDS": shards_state,
                            "UNIT_RESULT": result,
                        },
                    ),
                    result in accepted,
                    f"{selection} {shards_state} {result!r}",
                )
        downloads = {
            step["if"]: step["with"]
            for step in final["steps"]
            if step.get("uses", "").startswith("actions/download-artifact@")
        }
        current = downloads[
            "${{ needs.select.outputs.mode == 'full' && needs.select.outputs.shards == 'enabled' }}"
        ]
        reused = downloads["${{ needs.select.outputs.mode == 'reuse' }}"]
        self.assertEqual(current["pattern"], "provider-unit-receipt-*")
        self.assertTrue(current["path"].endswith("provider-unit-receipts"))
        self.assertNotIn("run-id", current)
        self.assertEqual(reused["pattern"], "provider-unit-receipt-*")
        self.assertTrue(reused["path"].endswith("provider-unit-receipts"))
        self.assertEqual(reused["run-id"], "${{ needs.select.outputs.qualified_run_id }}")
        self.assertEqual(reused["github-token"], "${{ github.token }}")
        final_command = next(
            step["run"]
            for step in final["steps"]
            if step.get("name")
            == "Build and qualify the disclosed provider security patch"
        )
        self.assertIn("--test-receipts", final_command)
        self.assertIn("--test-shards 16", final_command)
        build = next(
            step for step in final["steps"]
            if step.get("name") == "Build and qualify the disclosed provider security patch"
        )
        self.assertEqual(build["env"]["QUALIFICATION_ID"],
                         "${{ needs.select.outputs.qualified_sha || github.sha }}")
        self.assertEqual(final_command.count("scripts/test_tls_profile.py"), 3)
        self.assertIn("scripts/check_secure_provider.py", final_command)


if __name__ == "__main__":
    unittest.main()
