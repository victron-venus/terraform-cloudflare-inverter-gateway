#!/usr/bin/env python3
"""Place one job shape on the rung of the runner ladder that can serve it.

The shard matrix used to take its runner from a variable chain —
``CI_RUNNER_PIN_CI`` → ``CI_RUNNER_CI_LABELS`` → ``CI_RUNNER_LABELS`` →
``CI_RUNNER_HOSTED_LABELS`` → ``ubuntu-24.04``. A chain is not a ladder: it has
no tier order, no budget switch, no capability ceiling and no fall-through, so
whichever variable happened to be set held all sixteen shards until a person
edited it. An allowance that expired left the matrix queued against a label
nothing serves, and nobody was told.

This asks the toolkit's own ladder tables instead — ``scripts/runner_tiers.py``
for the tiers, ``scripts/runner_capabilities.py`` for what each one can actually
serve, and ``scripts/runner_budget.py`` for the lever each one stands down
through — and walks the operator's fixed order, skipping a rung only for a
reason it states by name:

  * the shape's own profile refuses it (the terminator pool and this matrix);
  * the tier's allowance is spent (``CI_RUNNER_<TIER>_BUDGET=exhausted``);
  * the repository has no label for it at all;
  * the tier provably cannot serve the job's class.

The answer is published as the labels a matrix ``runs-on`` consumes, and the
whole walk is written to the job summary so the decision is readable in the run
rather than inferred from which runner a job happened to land on.

Nothing here writes a variable and nothing here reads ``CI_RUNNER_MODE``: the
tier comes from the ladder's own tables, exactly as the rendered quality gate's
tiers do.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

# The tier order is the operator's, and it is read from the toolkit rather than
# repeated here. This tuple is the guard that the tables this profile's reasons
# were written against are still the tables it is reading: a reordering of the
# ladder changes every fall-through below it, so the placement refuses instead of
# silently placing a matrix on a rung nobody meant it to reach.
EXPECTED_ORDER = (
    "github-hosted",
    "blacksmith",
    "sengi",
    "ubicloud",
    "runcloud",
    "self-hosted",
)

# The variable each rung's labels come from. The ladder reads these same names in
# its own `ladder-preflight`, one per tier, because a GitHub expression cannot
# index a variable by a loop variable. The order of the rungs, the class each one
# serves and the budget lever it stands down through are all read from the
# toolkit; only these names are repeated, and they are the ladder's documented
# contract rather than a table of facts about a machine.
TIER_LABELS = {
    "github-hosted": "CI_RUNNER_HOSTED_LABELS",
    "blacksmith": "CI_RUNNER_BLACKSMITH_LABELS",
    "sengi": "CI_RUNNER_SENGI_LABELS",
    "ubicloud": "CI_RUNNER_UBICLOUD_LABELS",
    "runcloud": "CI_RUNNER_CLOUD_LABELS",
    "self-hosted": "CI_RUNNER_LABELS",
}

# One entry per job shape. `requirement` is what the shape needs a machine to be;
# `refuse` is a rung this shape must not be offered even when the rung could serve
# it, with the reason written beside it, because a refusal that is only an absence
# of code reads as an oversight to the next person who widens the profile.
PROFILES = {
    "shard-matrix": {
        # The shards compile one pinned provider source tree and run one
        # sixteenth of its unit suite: no container, four cores, and enough
        # memory for the Go build rather than for the symbol-level scan, which
        # runs once in `provider_scan` and is adopted here as evidence.
        "requirement": {
            "os": "linux",
            "arch": "x64",
            "cores": 4,
            "memory_gb": 16,
            "docker": False,
        },
        "refuse": {
            # The private pool is the ladder's terminator: it always answers, it
            # is conserved, and it serves one slot. Sixteen shards of roughly
            # forty-five minutes each, queued behind each other on that slot,
            # would stall every other repository's pipeline for hours. So this
            # shape never asks for the pool — a rule of this profile, not a
            # consequence of its measured size.
            "self-hosted": (
                "16 shards of about 45 minutes would serialise on the terminator "
                "pool's single conserved slot and stall every other repository"
            ),
        },
        # A rung this repository does not have. It is reported as absent, with the
        # reason, on every run, so a reader sees a gap in the ladder rather than
        # believing the walk covered it — and so nobody re-enables the label
        # without reading what it cost last time. A label naming no runner is a
        # defect, not configuration: offering it again buys the same wait.
        "absent": {
            "ubicloud": (
                "no runner serves this repository: the label was handed to a real job "
                "on 2026-12-16 and none claimed it for 44 minutes (run 49843103159, "
                "runner_name empty). Re-enable by passing CI_RUNNER_UBICLOUD_LABELS to "
                "the placement again once a runner answers it"
            ),
        },
    },
}


def load_toolkit(directory):
    """Import the ladder's tables from the toolkit revision this repository pins."""
    scripts = Path(directory).resolve() / "scripts"
    if not (scripts / "runner_capabilities.py").is_file():
        raise SystemExit(f"The runner toolkit is not checked out at {directory}")
    sys.path.insert(0, str(scripts))
    import runner_budget  # pylint: disable=import-outside-toplevel
    import runner_capabilities  # pylint: disable=import-outside-toplevel
    import runner_tiers  # pylint: disable=import-outside-toplevel

    if tuple(runner_capabilities.TIERS) != EXPECTED_ORDER:
        raise SystemExit(
            "The ladder's tier order is now %s, and this placement's profiles are "
            "written for %s; review the fall-through before placing anything."
            % (list(runner_capabilities.TIERS), list(EXPECTED_ORDER))
        )
    return runner_tiers, runner_capabilities, runner_budget


def budget_state(runner_budget, tier, environ, private):
    """Whether this tier's own lever has stood it down, and the variable that did.

    A standard runner on a public repository is free and unlimited, so the hosted
    allowance cannot be spent there — the ladder's hosted rung says the same thing
    in its own `if:`, and a placement that ignored it would skip a rung the run
    would have taken.
    """
    names = runner_budget.LEVERS.get(tier)
    if names is None:
        return False, ""
    if tier == "github-hosted" and not private:
        return False, ""
    for name in (names, *runner_budget.ALIASES.get(tier, ())):
        if (environ.get(name) or "").strip().lower() == "exhausted":
            return True, name
    return False, ""


def _labels(raw, fallback):
    """The label array a tier's variable names, or the ladder's own default.

    An unset variable is not the same fact as a variable set to `[]`. The first
    means the repository inherits the tier's own default, which is how `ubuntu`-
    `24.04` stays the hosted rung's label; the second means the operator stood
    the rung down by naming no runner, and the ladder's preflight reads it the
    same way (`absent`, not `unknown`).
    """
    text = (raw or "").strip()
    if not text:
        return list(fallback), ""
    try:
        parsed = json.loads(text)
    except ValueError:
        return [], f"{text} is not a JSON array of labels"
    names = [item for item in parsed] if isinstance(parsed, list) else None
    if names is None or not all(isinstance(item, str) and item for item in names):
        return [], f"{text} is not a JSON array of labels"
    if not names:
        return [], f"{text} names no runner, so the rung is stood down"
    return names, ""


def requirement(runner_capabilities, profile):
    """The toolkit's requirement for this shape, with every field named.

    Spelled out rather than splatted from the profile: a toolkit rename of an
    input must break this loop, not fall back to that input's default of zero and
    place a matrix on a machine nobody sized.
    """
    wanted = profile["requirement"]
    return runner_capabilities.requirement(
        os_name=wanted["os"],
        arch=wanted["arch"],
        cores=wanted["cores"],
        memory_gb=wanted["memory_gb"],
        docker=wanted["docker"],
    )


def describe(needed):
    """The requirement in the words a refusal and a choice both quote."""
    return "%s/%s, %d cores, %d GiB, %s" % (
        needed["os"],
        needed["arch"],
        needed["cores"],
        needed["memory_gb"],
        "a Docker daemon" if needed["docker"] else "no Docker daemon",
    )


def decide(tiers, tools, profile, environ, private, trusted):
    """Walk the ladder in order and return one decision per rung."""
    runner_tiers, runner_capabilities, runner_budget = tools
    needed = requirement(runner_capabilities, profile)
    decisions = []
    chosen = None
    for tier in tiers:
        variable = TIER_LABELS[tier]
        decision = {"tier": tier, "variable": variable, "labels": None, "why": ""}
        decisions.append(decision)
        if tier in profile["refuse"]:
            # A property of the shape, not of this walk: it is reported on every
            # run, including the runs where a rung above it answered, because the
            # exclusion is the rule a reader has to be able to see.
            decision["decision"] = "refused"
            decision["why"] = "this shape never asks for it: " + profile["refuse"][tier]
            continue
        if tier in profile.get("absent", {}):
            decision["decision"] = "absent"
            decision["why"] = profile["absent"][tier]
            continue
        if chosen is not None:
            decision["decision"] = "not attempted"
            decision["why"] = f"{chosen} answered first"
            continue
        if private and tier != "github-hosted" and not trusted:
            decision["decision"] = "skipped"
            decision["why"] = (
                "the event is outside the trusted boundary and this repository is "
                "private, so no paid rung may be reached"
            )
            continue
        exhausted, lever = budget_state(
            runner_budget, tier, environ, private
        )
        if exhausted:
            decision["decision"] = "skipped"
            decision["why"] = f"budget exhausted: {lever}"
            continue
        labels, problem = _labels(
            environ.get(variable), runner_tiers.HOSTED if tier == "github-hosted" else ()
        )
        if problem:
            decision["decision"] = "skipped"
            decision["why"] = problem
            continue
        if not labels:
            decision["decision"] = "skipped"
            decision["why"] = f"no label in this repository: {variable} is unset"
            continue
        refusal = runner_capabilities.refuses(tier, needed, private or None)
        if refusal:
            decision["decision"] = "skipped"
            decision["why"] = refusal
            continue
        decision["decision"] = "chosen"
        decision["labels"] = labels
        decision["why"] = describe(needed)
        chosen = tier
    return decisions, chosen


def table(profile_name, needed, decisions, chosen):
    """The walk as the reader of a run summary needs it: every rung, by name."""
    lines = [
        f"### Runner placement — profile `{profile_name}`",
        "",
        "Requirement: " + describe(needed) + ".",
        "",
    ]
    if chosen is None:
        lines.append("**No rung of the ladder can serve this shape.**")
    else:
        labels = next(item["labels"] for item in decisions if item["tier"] == chosen)
        lines.append(f"**Chosen: {chosen}** → `{json.dumps(labels)}`")
    lines += ["", "| rung | decision | why |", "| --- | --- | --- |"]
    for index, item in enumerate(decisions, start=1):
        lines.append(
            "| %d. %s | %s | %s |"
            % (index, item["tier"], item["decision"], item["why"])
        )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolkit", required=True, type=Path,
                        help="Checkout of victron-venus/venus-os-ci-toolkit holding the tables")
    parser.add_argument("--profile", required=True, choices=sorted(PROFILES))
    parser.add_argument("--repository", required=True, choices=("public", "private"),
                        help="github.event.repository.private, which fixes some rungs' class")
    parser.add_argument("--untrusted", action="store_true",
                        help="The event is outside the trusted boundary (fork PR, topic branch)")
    parser.add_argument("--summary", type=Path, help="Write the walk to this step summary")
    parser.add_argument("--output", type=Path, help="Publish labels= and tier= here")
    arguments = parser.parse_args()

    runner_tiers, runner_capabilities, budget = load_toolkit(arguments.toolkit)
    profile = PROFILES[arguments.profile]
    decisions, chosen = decide(
        runner_capabilities.TIERS,
        (runner_tiers, runner_capabilities, budget),
        profile,
        os.environ,
        arguments.repository == "private",
        not arguments.untrusted,
    )
    needed = requirement(runner_capabilities, profile)
    report = table(arguments.profile, needed, decisions, chosen)
    sys.stdout.write(report)
    if arguments.summary is not None:
        with arguments.summary.open("a", encoding="utf-8") as stream:
            stream.write(report)
    if chosen is None:
        raise SystemExit(
            "No rung of the ladder can serve the %s shape; every rung is in the "
            "summary above with its reason." % arguments.profile
        )
    labels = next(item["labels"] for item in decisions if item["tier"] == chosen)
    if arguments.output is not None:
        with arguments.output.open("a", encoding="utf-8") as stream:
            stream.write("tier=%s\n" % chosen)
            stream.write("labels=%s\n" % json.dumps(labels))
    print("placed %s on %s %s" % (arguments.profile, chosen, json.dumps(labels)))


if __name__ == "__main__":
    main()
