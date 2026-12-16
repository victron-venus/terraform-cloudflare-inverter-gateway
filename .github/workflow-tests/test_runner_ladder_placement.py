"""Every job takes its runner from the placement, and no job selects one by a variable.

The 16-shard provider matrix is the whole cost of a full qualification, and it
used to pick its runner with `CI_RUNNER_MODE`, then with a label chain
(`CI_RUNNER_PIN_CI` → `CI_RUNNER_CI_LABELS` → … → `ubuntu-24.04`). A mode answers
"may this repository use the pool"; a chain has no order, no budget switch, no
capability ceiling and no fall-through, so whichever variable was set held every
shard until a person edited it.

These tests hold every workflow to no mode at all, hold the security jobs to the
permissions their placement cannot grant, and hold `validate.yml` to the
placement: one job decides, from the ladder's own tables, and every other job runs
where it said — including behind the trusted-event boundary, which now lives in
the placement rather than in each job's `runs-on`.
"""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
PLACEMENT = ROOT / "scripts" / "runner_placement.py"
DECIDED = "${{ fromJSON(needs.placement.outputs.labels) }}"
# The rungs whose labels a workflow reads. The placement reads them from its own
# env block; no job's runner may read one directly any more.
RUNGS = (
    "CI_RUNNER_HOSTED_LABELS",
    "CI_RUNNER_BLACKSMITH_LABELS",
    "CI_RUNNER_SENGI_LABELS",
    "CI_RUNNER_UBICLOUD_LABELS",
    "CI_RUNNER_CLOUD_LABELS",
    "CI_RUNNER_LABELS",
    "CI_RUNNER_CI_LABELS",
)
TRUSTED = (
    "(github.event_name == 'pull_request' && "
    "github.event.pull_request.head.repo.full_name == github.repository)"
)


def load(name):
    """Parse one workflow, keeping every scalar a string."""
    return yaml.load(  # nosec B506 - BaseLoader subclass, no object construction
        (WORKFLOWS / name).read_text(), Loader=yaml.BaseLoader
    )


class RunnerLadderPlacementTests(unittest.TestCase):
    """Keep validate.yml on the rung the placement chose for this run."""

    def test_no_workflow_selects_a_runner_by_mode(self):
        for path in sorted(WORKFLOWS.glob("*.y*ml")):
            with self.subTest(workflow=path.name):
                self.assertNotIn("CI_RUNNER_MODE", path.read_text())

    def test_no_validate_job_takes_its_runner_from_a_label_variable(self):
        runners = {name: job.get("runs-on") for name, job in load("validate.yml")["jobs"].items()}
        for name, runner in runners.items():
            with self.subTest(job=name):
                self.assertFalse(
                    [rung for rung in RUNGS if rung in (runner or "")],
                    f"{name} still resolves its runner from a variable: {runner}",
                )

    def test_every_job_but_the_placement_runs_where_the_placement_said(self):
        jobs = load("validate.yml")["jobs"]
        decided = [name for name, job in jobs.items() if job.get("runs-on") == DECIDED]
        self.assertEqual(
            sorted(decided),
            ["provider_scan", "provider_unit_tests", "select", "validate"],
        )
        for name in decided:
            with self.subTest(job=name):
                self.assertIn("placement", jobs[name].get("needs", []))

    def test_the_placement_itself_does_not_wait_on_the_ladder(self):
        # The job that decides where everything runs cannot be one of the jobs it
        # decides about, or a rung that never starts would stall the decision: the
        # control lane answers first, then hosted compute, which always starts.
        placement = load("validate.yml")["jobs"]["placement"]
        self.assertNotIn("needs", placement)
        self.assertIn("vars.CI_RUNNER_CONTROL_LABELS", placement["runs-on"])
        self.assertIn("'[\"ubuntu-24.04\"]'", placement["runs-on"])
        source = (WORKFLOWS / "validate.yml").read_text()
        self.assertIn("runner_placement.py", source)
        # Every rung this repository has is handed to the placement, and only the
        # placement is handed it: a rung dropped from this block is a rung the walk
        # silently cannot see.
        step = next(
            item for item in placement["steps"] if item.get("id") == "place"
        )
        declared = [name for name in step["env"] if name.endswith("_LABELS")]
        self.assertEqual(
            sorted(declared), ["CI_RUNNER_BLACKSMITH_LABELS", "CI_RUNNER_CLOUD_LABELS",
                               "CI_RUNNER_HOSTED_LABELS", "CI_RUNNER_LABELS",
                               "CI_RUNNER_SENGI_LABELS"],
            "the placement's rung labels changed; ubicloud is absent here on purpose",
        )

    def test_the_trusted_boundary_moved_into_the_placement(self):
        # The pool term used to be guarded inside each job's `runs-on`. A job no
        # longer has a term of its own, so the guard is the placement's, and it is
        # still the same expression: a private repository reached by an untrusted
        # event may not be placed on a paid rung.
        step = next(
            item for item in load("validate.yml")["jobs"]["placement"]["steps"]
            if item.get("id") == "place"
        )
        self.assertIn(TRUSTED, step["env"]["TRUSTED_EVENT"])
        self.assertIn("--untrusted", step["run"])
        self.assertIn("outside the trusted boundary", PLACEMENT.read_text())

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

    def test_the_shard_matrix_keeps_its_shape_behind_the_switch(self):
        workflow = load("validate.yml")
        shards = workflow["jobs"]["provider_unit_tests"]
        self.assertIn("matrix", shards.get("strategy", {}))
        self.assertEqual(shards["strategy"]["matrix"]["shard"], [str(index) for index in range(16)])
        self.assertEqual(shards["runs-on"], workflow["jobs"]["select"]["runs-on"])
        # The qualification is stood down through one switch, published by the
        # selection job, and the matrix itself is never emptied: an empty matrix is
        # a workflow that cannot start, not a qualification that stood down.
        self.assertIn("needs.select.outputs.shards == 'enabled'", shards["if"])
        self.assertIn("Temporarily disabled", (WORKFLOWS / "validate.yml").read_text())

    def test_the_placement_excludes_the_terminator_pool_as_a_written_rule(self):
        source = PLACEMENT.read_text()
        self.assertIn('"self-hosted": (', source)
        self.assertIn("single conserved slot", source)


if __name__ == "__main__":
    unittest.main()
