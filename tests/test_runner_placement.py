"""The placement walks the ladder in the operator's order and says why.

The tier facts themselves belong to the toolkit and are proved there; these
tests hold the walk: which rung answers when one is spent, that the profile's
written refusals are reported on every run, and that a ladder whose order moved
stops the placement instead of placing a matrix on a rung nobody meant.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLACEMENT = ROOT / "scripts" / "runner_placement.py"

TOOLKIT_STUBS = {
    "runner_budget.py": """
LEVERS = {
    "github-hosted": "CI_RUNNER_HOSTED_BUDGET",
    "blacksmith": "CI_RUNNER_BLACKSMITH_BUDGET",
    "sengi": "CI_RUNNER_SENGI_BUDGET",
    "ubicloud": "CI_RUNNER_UBICLOUD_BUDGET",
    "runcloud": "CI_RUNNER_CLOUD_BUDGET",
}
ALIASES = {"github-hosted": ("CI_HOSTED_BUDGET",)}
""",
    "runner_tiers.py": """
HOSTED = ["ubuntu-24.04"]
DEFAULT = ["ubuntu-24.04"]
""",
    "runner_capabilities.py": """
TIERS = ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud", "self-hosted")

CLASSES = {
    "github-hosted": ("linux", "x64", 4, 16, True),
    "blacksmith": ("linux", "x64", 4, None, True),
    "sengi": ("linux", "x64", 4, 16, True),
    "ubicloud": ("linux", "x64", 4, 16, True),
    "runcloud": ("linux", "x64", None, None, True),
    "self-hosted": ("linux", "x64", 4, 6, False),
}


def requirement(os_name=None, arch=None, cores=0, memory_gb=0, docker=False):
    return {"os": os_name or "linux", "arch": arch or "x64",
            "cores": int(cores or 0), "memory_gb": int(memory_gb or 0),
            "docker": bool(docker)}


def refuses(tier, needed, private=None):
    systems, arches, cores, memory, docker = CLASSES[tier]
    if needed["os"] != systems or needed["arch"] != arches:
        return "%s cannot serve %s/%s" % (tier, needed["os"], needed["arch"])
    if needed["docker"] and not docker:
        return "%s has no Docker daemon" % tier
    if needed["cores"] and cores and needed["cores"] > cores:
        return "%s serves %d cores" % (tier, cores)
    if needed["memory_gb"] and memory and needed["memory_gb"] > memory:
        return "%s serves %d GiB" % (tier, memory)
    return ""
""",
}

LABELS = {
    "CI_RUNNER_HOSTED_LABELS": '["ubuntu-24.04"]',
    "CI_RUNNER_BLACKSMITH_LABELS": '["blacksmith-4vcpu-ubuntu-2604"]',
    "CI_RUNNER_SENGI_LABELS": '["sengi-basic-4-ubuntu-2404"]',
    "CI_RUNNER_UBICLOUD_LABELS": '["ubicloud-standard-4"]',
    "CI_RUNNER_LABELS": '["self-hosted","jit-ci-example"]',
}


class PlacementTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.toolkit = Path(self.directory.name) / "toolkit"
        (self.toolkit / "scripts").mkdir(parents=True)
        for name, source in TOOLKIT_STUBS.items():
            (self.toolkit / "scripts" / name).write_text(source)
        self.output = Path(self.directory.name) / "output"
        self.summary = Path(self.directory.name) / "summary.md"

    def place(self, *, tiers=None, class_name="public", untrusted=False, **variables):
        """Run the placement as the workflow runs it, and return its outputs."""
        if tiers is not None:
            path = self.toolkit / "scripts" / "runner_capabilities.py"
            source = path.read_text().replace(
                'TIERS = ("github-hosted", "blacksmith", "sengi", "ubicloud", "runcloud", "self-hosted")',
                "TIERS = " + repr(tuple(tiers)),
            )
            path.write_text(source)
        # Every tier variable comes from this test, never from the developer's
        # shell: a stray lever in the environment would decide the fixture.
        environment = {
            name: value for name, value in os.environ.items()
            if not name.startswith(("CI_RUNNER_", "CI_HOSTED_BUDGET"))
        }
        environment.update(LABELS)
        environment.update(variables)
        arguments = [sys.executable, str(PLACEMENT), "--toolkit", str(self.toolkit),
                     "--profile", "shard-matrix", "--repository", class_name,
                     "--output", str(self.output), "--summary", str(self.summary)]
        if untrusted:
            arguments.append("--untrusted")
        return subprocess.run(arguments, env=environment, capture_output=True, text=True,
                              timeout=60, check=False)

    def chosen(self):
        """The tier and labels the placement published."""
        published = dict(
            line.split("=", 1) for line in self.output.read_text().splitlines() if line
        )
        return published["tier"], json.loads(published["labels"])

    def test_the_first_rung_that_can_serve_the_shape_answers(self):
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.chosen(), ("github-hosted", ["ubuntu-24.04"]))
        self.assertIn("**Chosen: github-hosted**", self.summary.read_text())

    def test_the_hosted_allowance_cannot_be_spent_on_a_public_repository(self):
        # The ladder's own hosted rung runs whatever the lever says on a public
        # repository, because standard runners are free and unlimited there; a
        # placement that skipped it would drop a rung the run would have taken.
        # A public repository stands the rung down by naming no runner instead.
        result = self.place(CI_RUNNER_HOSTED_BUDGET="exhausted")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.chosen()[0], "github-hosted")

    def test_a_spent_rung_is_skipped_and_the_next_is_attempted(self):
        result = self.place(
            CI_RUNNER_HOSTED_LABELS="[]", CI_RUNNER_BLACKSMITH_BUDGET="exhausted"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.chosen(), ("sengi", ["sengi-basic-4-ubuntu-2404"]))
        summary = self.summary.read_text()
        self.assertIn(
            "| 2. blacksmith | skipped | budget exhausted: CI_RUNNER_BLACKSMITH_BUDGET |",
            summary,
        )

    def test_a_rung_this_repository_does_not_have_is_reported_as_absent(self):
        # Ubicloud's label reached a real job on 2026-12-16 and no runner claimed
        # it for 44 minutes, so the rung is absent here rather than merely spent.
        # It is said out loud on every run, whichever rung answers: a reader has to
        # see the gap, not infer it from a job that never started.
        for variables in ({}, {"CI_RUNNER_HOSTED_LABELS": "[]"}):
            with self.subTest(variables=variables):
                self.summary.unlink(missing_ok=True)
                result = self.place(**variables)
                self.assertEqual(result.returncode, 0, result.stderr)
                summary = self.summary.read_text()
                self.assertIn("| 4. ubicloud | absent |", summary)
                self.assertIn("no runner serves this repository", summary)
                self.assertNotEqual(self.chosen()[0], "ubicloud")

    def test_the_walk_stops_at_the_gap_it_cannot_cross(self):
        # Hosted stood down and sengi spent leaves only the absent rung and the
        # rule-refused one: the run names both instead of placing the matrix on a
        # label nothing answers.
        result = self.place(
            CI_RUNNER_HOSTED_LABELS="[]",
            CI_RUNNER_BLACKSMITH_BUDGET="exhausted",
            CI_RUNNER_SENGI_BUDGET="exhausted",
        )
        self.assertEqual(result.returncode, 1)
        summary = self.summary.read_text()
        self.assertIn("| 3. sengi | skipped | budget exhausted", summary)
        self.assertIn("| 4. ubicloud | absent |", summary)
        self.assertIn("| 5. runcloud | skipped | no label in this repository", summary)
        self.assertIn("| 6. self-hosted | refused |", summary)
        self.assertIn("No rung of the ladder can serve", summary)

    def test_a_rung_with_no_label_in_the_repository_is_skipped(self):
        result = self.place(
            CI_RUNNER_HOSTED_LABELS="[]",
            CI_RUNNER_BLACKSMITH_BUDGET="exhausted",
            CI_RUNNER_SENGI_BUDGET="exhausted",
            CI_RUNNER_UBICLOUD_BUDGET="exhausted",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "| 5. runcloud | skipped | no label in this repository: "
            "CI_RUNNER_CLOUD_LABELS is unset |",
            self.summary.read_text(),
        )

    def test_an_empty_label_list_stands_a_rung_down(self):
        result = self.place(CI_RUNNER_HOSTED_LABELS="[]")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.chosen(), ("blacksmith", ["blacksmith-4vcpu-ubuntu-2604"]))
        self.assertIn("names no runner", self.summary.read_text())

    def test_the_terminator_pool_is_refused_by_written_rule_on_every_run(self):
        for variables in ({}, {"CI_RUNNER_HOSTED_LABELS": "[]",
                               "CI_RUNNER_BLACKSMITH_BUDGET": "exhausted",
                               "CI_RUNNER_SENGI_BUDGET": "exhausted",
                               "CI_RUNNER_UBICLOUD_BUDGET": "exhausted",
                               "CI_RUNNER_CLOUD_BUDGET": "exhausted"}):
            with self.subTest(variables=variables):
                self.summary.unlink(missing_ok=True)
                result = self.place(**variables)
                summary = self.summary.read_text()
                self.assertIn("| 6. self-hosted | refused |", summary)
                self.assertIn("single conserved slot", summary)
                self.assertNotEqual(self.chosen()[0], "self-hosted")
                if variables:
                    # Everything above it is spent, so the only rung left is the
                    # one the profile refuses: the run says so instead of stalling.
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("No rung of the ladder can serve", summary)

    def test_a_private_repository_reached_by_an_untrusted_event_reaches_no_paid_rung(self):
        result = self.place(CI_RUNNER_HOSTED_LABELS="[]", class_name="private",
                            untrusted=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("outside the trusted boundary", self.summary.read_text())

    def test_a_reordered_ladder_stops_the_placement(self):
        result = self.place(tiers=["sengi", "github-hosted", "blacksmith", "ubicloud",
                                   "runcloud", "self-hosted"])
        self.assertEqual(result.returncode, 1)
        self.assertIn("tier order", result.stderr)


if __name__ == "__main__":
    unittest.main()
