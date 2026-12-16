"""Security boundaries of the opt-in provider build, without network access."""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "secure_provider", Path(__file__).parents[1] / "scripts/build_secure_provider.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SecureProviderBuildTests(unittest.TestCase):
    def test_real_go_filter_preserves_account_and_access_unit_tests(self):
        go = shutil.which("go")
        if not go:
            self.skipTest("Go is required for the actual provider test-filter regression")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module filterfixture\n\ngo 1.23\n")
            fixture = [
                'package filterfixture',
                'import ("os"; "testing")',
            ]
            names = ["TestAccount", "TestAccess", "TestAccidental"]
            for name in names:
                fixture.append(
                    f'func {name}(t *testing.T) {{ '
                    f'if err := os.WriteFile("{name}", []byte("ran"), 0600); '
                    'err != nil { t.Fatal(err) } }'
                )
            for name in ["TestAcc", "TestAccCloudflare", "TestAcc_Basic"]:
                fixture.append(f'func {name}(t *testing.T) {{ t.Fatal("acceptance selected") }}')
            (root / "filter_test.go").write_text("\n".join(fixture) + "\n")
            environment = {
                **os.environ, "GOWORK": "off", "GOENV": "off",
                "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOMAXPROCS": "2",
            }
            result = subprocess.run(
                MODULE.unit_test_command(go), cwd=root, env=environment,
                capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in names:
                self.assertEqual((root / name).read_text(), "ran")

    def test_scan_only_never_runs_tests_or_emits_binary_qualification(self):
        manifest = json.loads((Path(__file__).parents[1] / "security/provider/manifest.json").read_text())
        original_digest = MODULE.digest
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                args = SimpleNamespace(go=Path(sys.executable), output=output, scan_only=True,
                                       platform="linux_amd64", test_shard=None, test_receipts=None,
                                       scan_evidence=None)
                def extract(_archive, temporary):
                    source = temporary / manifest["source_root"]
                    source.mkdir()
                    (source / "LICENSE").write_text("fixture license")
                def stage(command, _source, environment, log, **_kwargs):
                    self.assertNotIn("test", command)
                    self.assertNotIn("build", command)
                    log.write_text("fixture scanner output")
                    if log.name == "source-vulnerabilities.log":
                        self.assertEqual(environment["GOOS"], "linux")
                        self.assertEqual(environment["GOARCH"], "amd64")
                    else:
                        self.assertNotIn("GOOS", environment)
                        self.assertNotIn("GOARCH", environment)
                    if failure and log.name == "source-vulnerabilities.log":
                        raise subprocess.CalledProcessError(1, command)
                def digest(path):
                    return manifest["source_sha256"] if path.name == "source.tar.gz" else original_digest(path)
                with patch.object(MODULE, "parse_arguments", return_value=args), patch.object(
                    MODULE, "verify_lock_version"
                ), patch.object(
                    MODULE.subprocess, "check_output", return_value=manifest["go_version"]
                ), patch.object(MODULE, "download_source"), patch.object(MODULE, "extract_source", side_effect=extract), patch.object(
                    MODULE, "digest", side_effect=digest
                ), patch.object(MODULE, "run", side_effect=stage), patch.object(MODULE, "qualify_tests") as qualify:
                    if failure:
                        with self.assertRaises(subprocess.CalledProcessError):
                            MODULE.main()
                        self.assertFalse((output / "source-scan.json").exists())
                    else:
                        MODULE.main()
                        evidence = json.loads((output / "source-scan.json").read_text())
                        self.assertFalse(evidence["unit_tests_executed"])
                        self.assertFalse(evidence["binary_emitted"])
                    qualify.assert_not_called()
                    self.assertFalse((output / "provenance.json").exists())
                    self.assertFalse((output / manifest["binary_name"]).exists())

    def test_shared_scan_evidence_must_describe_this_checkout(self):
        manifest = json.loads((Path(__file__).parents[1] / "security/provider/manifest.json").read_text())
        original_digest = MODULE.digest
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shared = root / "shared"
            output = root / "output"
            shared.mkdir()
            output.mkdir()
            (shared / "source-vulnerabilities.log").write_text("fixture scanner output")

            def record(**overrides):
                evidence = {
                    "kind": "source-vulnerability-scan",
                    "manifest": manifest,
                    "actual_go_version": manifest["go_version"],
                    "platform": "linux_amd64",
                    "builder_sha256": original_digest(Path(MODULE.__file__)),
                    "scan_log_sha256": original_digest(shared / "source-vulnerabilities.log"),
                    "unit_tests_executed": False,
                    "binary_emitted": False,
                }
                evidence.update(overrides)
                (shared / "source-scan.json").write_text(json.dumps(evidence))

            for field, value in (
                ("kind", "unit-test-qualification"),
                ("manifest", {**manifest, "source_commit": "0" * 40}),
                ("actual_go_version", "go1.27.4"),
                ("platform", "darwin_arm64"),
                ("builder_sha256", "0" * 64),
                ("scan_log_sha256", "0" * 64),
            ):
                with self.subTest(field=field):
                    record(**{field: value})
                    with self.assertRaises(SystemExit):
                        MODULE.adopt_scan_evidence(
                            shared, output, manifest, manifest["go_version"], "linux_amd64"
                        )
                    self.assertFalse((output / "source-scan.json").exists())
            record()
            MODULE.adopt_scan_evidence(
                shared, output, manifest, manifest["go_version"], "linux_amd64"
            )
            adopted = json.loads((output / "source-scan.json").read_text())
            self.assertEqual(adopted["manifest"]["source_commit"], manifest["source_commit"])
            self.assertEqual(
                (output / "source-vulnerabilities.log").read_text(), "fixture scanner output"
            )

    def test_shard_adopts_the_shared_scan_instead_of_scanning_again(self):
        manifest = json.loads((Path(__file__).parents[1] / "security/provider/manifest.json").read_text())
        original_digest = MODULE.digest
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shared = root / "shared"
            output = root / "output"
            shared.mkdir()
            (shared / "source-vulnerabilities.log").write_text("fixture scanner output")
            (shared / "source-scan.json").write_text(json.dumps({
                "kind": "source-vulnerability-scan",
                "manifest": manifest,
                "actual_go_version": manifest["go_version"],
                "platform": "linux_amd64",
                "builder_sha256": original_digest(Path(MODULE.__file__)),
                "scan_log_sha256": original_digest(shared / "source-vulnerabilities.log"),
                "unit_tests_executed": False,
                "binary_emitted": False,
            }))
            args = SimpleNamespace(
                go=Path(sys.executable), output=output, scan_only=False,
                platform="linux_amd64", test_shard=0, test_receipts=None,
                test_shards=16, qualification_id="a" * 40, scan_evidence=shared,
            )
            commands = []

            def extract(_archive, temporary):
                source = temporary / manifest["source_root"]
                source.mkdir()
                (source / "LICENSE").write_text("fixture license")

            def stage(command, _source, _environment, log, **_kwargs):
                commands.append(" ".join(str(item) for item in command))
                log.write_text("fixture")

            def digest(path):
                if path.name == "source.tar.gz":
                    return manifest["source_sha256"]
                return original_digest(path)

            with patch.object(MODULE, "parse_arguments", return_value=args), patch.object(
                MODULE, "verify_lock_version"
            ), patch.object(
                MODULE.subprocess, "check_output", return_value=manifest["go_version"]
            ), patch.object(MODULE, "download_source"), patch.object(
                MODULE, "extract_source", side_effect=extract
            ), patch.object(MODULE, "digest", side_effect=digest), patch.object(
                MODULE, "run", side_effect=stage
            ), patch.object(MODULE, "qualify_tests", return_value={}) as qualify:
                MODULE.main()
            qualify.assert_called_once()
            self.assertFalse([command for command in commands if "govulncheck" in command])
            self.assertTrue((output / "source-scan.json").is_file())

    def test_scan_evidence_is_only_accepted_by_a_test_shard(self):
        argv = [
            "build", "--go", "go", "--output", "out", "--platform", "linux_amd64",
            "--scan-evidence", "shared",
        ]
        with patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                MODULE.parse_arguments()

    def test_standalone_retains_full_suite_with_multi_hour_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(test_shard=None, test_receipts=None)
            with patch.object(MODULE, "run") as run:
                result = MODULE.qualify_tests(
                    "go", root, {}, root, args, {}, "go1.27.2"
                )
            self.assertEqual(result, {})
            self.assertEqual(run.call_count, 1)
            command = run.call_args.args[0]
            self.assertEqual(command[-1], "./...")
            self.assertIn("-count=1", command)
            self.assertEqual(run.call_args.kwargs["timeout"], 12 * 60 * 60)

    def test_stage_output_is_retained_and_failure_still_propagates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertRaises(subprocess.CalledProcessError):
                    MODULE.run(
                        [sys.executable, "-c", "print('fixture diagnostic'); raise SystemExit(7)"],
                        root, dict(os.environ), root / "stage.log", timeout=5,
                    )
            self.assertEqual((root / "stage.log").read_text(), "fixture diagnostic\n")
            self.assertIn("fixture diagnostic", output.getvalue())
            timing = json.loads((root / "stage-timings.jsonl").read_text())
            self.assertEqual(timing["stage"], "stage")
            self.assertFalse(timing["success"])
            self.assertGreaterEqual(timing["elapsed_seconds"], 0)

    def test_timeout_stops_child_even_if_driver_exits_on_term(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "heartbeat"
            child = (
                "import signal,time,pathlib; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                f"p=pathlib.Path({str(marker)!r}); "
                "exec('while True:\\n p.write_text(str(time.monotonic()))\\n time.sleep(0.02)')"
            )
            driver = (
                "import subprocess,sys,time; "
                f"subprocess.Popen([sys.executable,'-c',{child!r}]); time.sleep(60)"
            )
            with self.assertRaisesRegex(SystemExit, "Build stage exceeded"):
                MODULE.run(
                    [sys.executable, "-c", driver], root, dict(os.environ),
                    root / "stage.log", timeout=1,
                )
            self.assertTrue(marker.exists(), "Synthetic child must run before timeout")
            stopped = marker.read_text()
            time.sleep(0.1)
            self.assertEqual(marker.read_text(), stopped)

    def test_archive_cannot_escape_or_create_links(self):
        for name, kind in [
            ("../escape", tarfile.REGTYPE),
            ("/escape", tarfile.REGTYPE),
            ("source/link", tarfile.SYMTYPE),
            ("source/link", tarfile.LNKTYPE),
        ]:
            with (
                self.subTest(name=name, kind=kind),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                archive = root / "source.tar.gz"
                with tarfile.open(archive, "w:gz") as bundle:
                    entry = tarfile.TarInfo(name)
                    entry.type = kind
                    entry.linkname = "/outside"
                    bundle.addfile(entry)
                with self.assertRaises(ValueError):
                    MODULE.extract_source(archive, root / "extracted")
                self.assertFalse((root / "extracted").exists())

    def test_regular_source_archive_is_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                content = b"synthetic source"
                entry = tarfile.TarInfo("source/main.go")
                entry.size = len(content)
                bundle.addfile(entry, io.BytesIO(content))
            MODULE.extract_source(archive, root / "extracted")
            self.assertEqual((root / "extracted/source/main.go").read_bytes(), content)

    def test_build_cannot_inherit_operator_credentials_or_compiler_overrides(self):
        private = {
            "CLOUDFLARE_API_TOKEN": "private",
            "AWS_ACCESS_KEY_ID": "private",
            "TF_CLI_CONFIG_FILE": "/private/config",
            "TF_REATTACH_PROVIDERS": "private",
            "GOPRIVATE": "*",
            "GOINSECURE": "*",
            "GOFLAGS": "-modfile=/private/go.mod",
            "GOROOT": "/unverified/compiler",
        }
        with patch.dict(os.environ, private):
            environment = MODULE.clean_environment(
                Path("/temporary"), Path("/verified/bin/go")
            )
        self.assertFalse(set(private) & set(environment))
        self.assertEqual(environment["GOTOOLCHAIN"], "local")
        self.assertEqual(environment["GODEBUG"], "fips140=on")
        self.assertEqual(environment["GOENV"], "off")
        self.assertEqual(environment["GOSUMDB"], "sum.golang.org")
        self.assertEqual(environment["PATH"].split(os.pathsep)[0], "/verified/bin")


if __name__ == "__main__":
    unittest.main()
