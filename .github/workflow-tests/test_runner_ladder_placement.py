"""Every job must resolve its runner from the labels, never a mode.

The 16-shard provider matrix is the whole cost of a full qualification, and it
used to pick its runner with `CI_RUNNER_MODE`, which no ladder tier reads. The
matrix therefore ran on hosted compute whatever pool the repository was given,
while the rendered quality-gate callers placed their metadata jobs on the pool.
These tests hold every job to the same resolver the callers use, and hold the
security jobs to the permissions they declare while their placement changes.
"""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
HOSTED_FALLBACK = "'[\"ubuntu-24.04\"]'"
ORDERED_TERMS = (
    "vars.CI_RUNNER_PIN_CI",
    "vars.CI_RUNNER_CI_LABELS",
    "vars.CI_RUNNER_LABELS",
    "vars.CI_RUNNER_HOSTED_LABELS",
    HOSTED_FALLBACK,
)


def load(name):
    """Parse one workflow, keeping every scalar a string."""
    return yaml.load(  # nosec B506 - BaseLoader subclass, no object construction
        (WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader
    )


class RunnerLadderPlacementTests(unittest.TestCase):
    """Keep validate.yml on the tier the repository's labels select."""

    def test_no_workflow_selects_a_runner_by_mode(self):
        for path in sorted(WORKFLOWS.glob("*.y*ml")):
            with self.subTest(workflow=path.name):
                self.assertNotIn("CI_RUNNER_MODE", path.read_text())

    def test_validate_jobs_resolve_runners_through_the_labels(self):
        workflow = load("validate.yml")
        runners = {name: job.get("runs-on") for name, job in workflow["jobs"].items()}
        self.assertEqual(len(runners), 4)
        self.assertEqual(
            len(set(runners.values())), 1, f"validate.yml jobs disagree on runner: {runners}"
        )
        resolver = next(iter(runners.values()))
        for term in ORDERED_TERMS:
            with self.subTest(term=term):
                self.assertIn(term, resolver)
        positions = [resolver.index(term) for term in ORDERED_TERMS]
        self.assertEqual(positions, sorted(positions), "tier order changed")

    def test_pool_terms_stay_behind_the_trusted_event_boundary(self):
        resolver = next(iter(load("validate.yml")["jobs"].values()))["runs-on"]
        trusted = (
            "(github.event_name == 'pull_request' && "
            "github.event.pull_request.head.repo.full_name == github.repository)"
        )
        self.assertIn(trusted, resolver)
        self.assertLess(resolver.index(trusted), resolver.index("vars.CI_RUNNER_LABELS"))
        self.assertIn("'[\"untrusted-event-refused\"]'", resolver)

    def test_security_jobs_keep_the_permissions_placement_cannot_grant(self):
        declared = {
            ("codeql.yml", "analyze"): {"actions": "read", "contents": "read", "security-events": "write"},
            ("scorecards.yml", "analysis"): {"contents": "read", "actions": "read", "security-events": "write"},
            ("scorecards.yml", "scorecard"): {
                "id-token": "write",
                "contents": "read",
                "actions": "read",
                "issues": "read",
                "pull-requests": "read",
                "checks": "read",
            },
        }
        for (workflow_name, job_name), permissions in declared.items():
            with self.subTest(workflow=workflow_name, job=job_name):
                self.assertEqual(load(workflow_name)["jobs"][job_name]["permissions"], permissions)

    def test_shards_report_their_placement_inputs(self):
        workflow = load("validate.yml")
        shards = workflow["jobs"]["provider_unit_tests"]
        self.assertIn("matrix", shards.get("strategy", {}))
        self.assertEqual(shards["runs-on"], workflow["jobs"]["select"]["runs-on"])


if __name__ == "__main__":
    unittest.main()
