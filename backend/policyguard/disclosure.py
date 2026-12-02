
import json
from collections.abc import Collection, Iterable, Mapping
from typing import Any

Label = dict[str, Any]
"""{"sensitivity": int, "compartments": set[str]}"""

SENSITIVITY = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}
SENSITIVITY_NAMES = {value: name for name, value in SENSITIVITY.items()}
STAFF_ROLES = {"support", "manager", "policy_admin"}

ROLE_SENSITIVITY = {"support": SENSITIVITY["CONFIDENTIAL"], "manager": SENSITIVITY["RESTRICTED"],
                     "policy_admin": SENSITIVITY["RESTRICTED"], "customer": SENSITIVITY["INTERNAL"]}


def default_sensitivity(role: str) -> int:
    return ROLE_SENSITIVITY.get(role, SENSITIVITY["INTERNAL"])


def resource_label(row: Mapping[str, Any]) -> Label:
    explicit = row["compartments_json"] if isinstance(row["compartments_json"], list) else json.loads(row["compartments_json"])
    return {"sensitivity": row["sensitivity"], "compartments": set(explicit)}


def actor_rights(actor: Mapping[str, Any]) -> Label:
    compartments = {"*"} if actor["role"] in STAFF_ROLES else {f"customer:{actor['id']}"}
    return {"max_sensitivity": actor["max_sensitivity"], "compartments": compartments}


def satisfies(label: Label, rights: Label) -> bool:
    if type(label["sensitivity"]) is not int or not 0 <= label["sensitivity"] <= SENSITIVITY["RESTRICTED"]:
        return False
    if label["sensitivity"] > rights["max_sensitivity"]:
        return False
    return "*" in rights["compartments"] or label["compartments"] <= rights["compartments"]


def validated_label(sensitivity: object, compartments: object, what: str = "label") -> tuple[int, list[str]]:
    if type(sensitivity) is not int or not 0 <= sensitivity <= SENSITIVITY["RESTRICTED"]:
        raise ValueError(f"Invalid {what}: sensitivity must be one of {sorted(SENSITIVITY_NAMES)}")
    if not isinstance(compartments, (list, tuple, set, frozenset)) \
            or any(not isinstance(tag, str) or not tag for tag in compartments):
        raise ValueError(f"Invalid {what}: compartments must be a collection of nonempty strings")
    return sensitivity, sorted(compartments)


def join_labels(labels: Collection[Label]) -> Label:
    if not labels:
        return {"sensitivity": SENSITIVITY["PUBLIC"], "compartments": set()}
    return {"sensitivity": max(label["sensitivity"] for label in labels),
            "compartments": set().union(*(label["compartments"] for label in labels))}


def partner_rights(partner: Mapping[str, Any]) -> Label:
    explicit = partner["compartments_json"] if isinstance(partner["compartments_json"], list) else json.loads(partner["compartments_json"])
    return {"max_sensitivity": partner["max_sensitivity"], "compartments": set(explicit)}


def observed_context_label(observed: Iterable[Mapping[str, Any]]) -> Label:
    return join_labels([{"sensitivity": item["sensitivity"], "compartments": set(item["compartments"])}
                        for item in observed])
