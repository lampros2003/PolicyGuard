"""Choose among independent compilations of one policy by how they decide, not by how they read.

A compiler's draft varies from run to run. Each draft is a total function from (tool, facts) to a decision, so
drafts can be compared exactly on the inputs that separate them. The draft that agrees most often with the majority
is the least idiosyncratic reading; the inputs on which the drafts disagree are where a reviewer should look first.
No labels are involved.
"""

import itertools
import random
from collections import Counter
from collections.abc import Sequence
from typing import Any

from .analysis import analyse
from .models import PolicyDraft, SourceDocument, carried_facts, fact_types
from .reference import checked_draft, decide
from .witnesses import joint_plan

MAX_INPUTS = 60_000
UNUSABLE = {"tool-without-permission"}


def _inputs(drafts: Sequence[PolicyDraft], limit: int) -> list[tuple[str, dict[str, Any]]]:
    """Every input that separates the drafts, or an even, reproducible sample of them when there are too many."""
    plan = joint_plan(drafts, fact_types())
    share = max(1, limit // max(1, len(plan)))
    inputs: list[tuple[str, dict[str, Any]]] = []
    for tool, names, values in plan:
        carried = carried_facts(tool)
        if carried is not None:  # a fact no call of the tool carries is unknown there, not one more value to try
            values = [options if name in carried else [None] for name, options in zip(names, values)]
        size = 1
        for options in values:
            size *= len(options)
        if size <= share:
            combinations: Any = itertools.product(*values)
        else:
            chooser = random.Random(f"{tool}:{size}")
            combinations = (tuple(chooser.choice(options) for options in values) for _ in range(share))
        inputs += [(tool, {name: value for name, value in zip(names, combination) if value is not None})
                   for combination in combinations]
    return inputs


def consensus(drafts: Sequence[PolicyDraft], source: SourceDocument, limit: int = MAX_INPUTS) -> dict[str, Any]:
    """The index of the draft closest to the majority, each draft's agreement, and where the drafts disagree.

    Call it inside `use_domain(...)` for the drafts' domain. With a tie the draft that allows less is preferred.

    A draft that has rules for a tool and no permission, without banning the tool outright, can never allow a call
    of it (`unusable_tools`). That hole is a defect for certain and no reading of the policy, and nothing after the
    pick fills it, so the draft with the fewest such tools is kept, however many drafts share the hole; agreement
    decides among those. Two kinds of tool are not counted, because what follows the pick can still make them
    usable: a tool whose rules contradict each other (settling and the calls for single clauses repair rules), and
    a tool an open clause of the draft holds (the permission is what that clause's answer is expected to give).
    """
    if len(drafts) < 2:
        raise ValueError("Consensus needs at least two drafts")
    inputs = _inputs(drafts, limit)
    checked = [checked_draft(draft, source) for draft in drafts]
    kinds = [[decide(draft, quarantined, tool, facts)["kind"] for tool, facts in inputs] for draft, quarantined in checked]
    agreed, allowed = [0] * len(drafts), [0] * len(drafts)
    decided, contested = 0, Counter[str]()
    examples: dict[str, list[dict[str, Any]]] = {}
    for position, (tool, facts) in enumerate(inputs):
        votes = [row[position] for row in kinds]
        tally = Counter(votes).most_common(2)
        if len(tally) > 1:
            contested[tool] += 1
            if len(examples.setdefault(tool, [])) < 3:
                examples[tool].append({"facts": facts, "decisions": votes})
        if len(tally) > 1 and tally[0][1] == tally[1][1]:
            continue
        decided += 1
        for index, vote in enumerate(votes):
            agreed[index] += vote == tally[0][0]
            allowed[index] += vote == "ALLOW" and tally[0][0] != "ALLOW"
    agreement = [count / decided if decided else 1.0 for count in agreed]
    unusable = [sorted({finding.subject for finding in analyse(draft, source) if finding.code in UNUSABLE} - held)
                for draft, (_, held) in zip(drafts, checked)]
    index = max(range(len(drafts)), key=lambda i: (-len(unusable[i]), agreed[i], -allowed[i], -i))
    return {"index": index, "agreement": agreement[index], "agreements": agreement, "inputs": len(inputs),
            "unusable_tools": unusable,
            "contested": {tool: {"inputs": count, "examples": examples[tool]} for tool, count in sorted(contested.items())}}
