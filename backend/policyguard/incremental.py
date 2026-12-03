"""Compile again only what changed in a policy since a previous bundle (`policyguard compile --previous`).

The policy is cut into sentences (`segments`): a heading, a list item and each sentence of a paragraph. The sentences
of the previous bundle's document are matched with those of the new one by their words, whatever the spacing, line
breaks or Markdown emphasis, and wherever they moved. A clause of the previous draft whose sentences are all found
again, next to each other and in the same order, is kept with its rules exactly as they were, anchored where those
sentences now stand in the new document. What a person settled with `policyguard resolve` is part of the draft, so it
is kept the same way.

Compiled again are the sentences that are new or changed, the other sentences of a clause that cited one (its clause
is written anew as a whole), and the sentences that lean on one: a sentence of the same paragraph that opens with a
word pointing back ("It", "This", "Such", "Otherwise"...) right after a changed or removed sentence, since what it
says depends on what it points at. Its other neighbours keep their rules: a sentence that names what it is about
means the same next to any neighbour, and compiling it again would only let the model's variance change rules that
nobody touched. The model gets those neighbours, with their rules, as context it must not rewrite. A clause a person
resolved is compiled again only when its own sentences change; one that leans on a changed sentence is kept and named
for a person to check.

A previous bundle is reused only for the same document and the same vocabulary, which `vocabulary.json` in the bundle
records. A bundle that does not record it is reused when its rules still fit the current vocabulary.
"""

import difflib
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .agents import anchor_quotes, digest, domain_schema, validate_draft
from .followup import RULE_FIELDS
from .models import PolicyDraft, SourceDocument, active_domain

VOCABULARY_FILE = "vocabulary.json"
CHANGES_FILE = "changes.json"
LEANS = re.compile(r"(?:it|its|this|that|these|those|such|they|them|their|he|she|his|her|the same|the above|"
                   r"otherwise|in (?:that|this|such) case|except|however|but|also|neither|nor|then)\b", re.IGNORECASE)
INSTRUCTION = (
    "This policy was compiled before and has since been edited. `part.passages` in the input are the passages that "
    "changed or that lean on a change: inventory the clauses of those passages only and write rules only for them. "
    "The rest of the source is there to read them by. `part.compiled` holds the clauses and rules the rest of the "
    "policy already has. They stay exactly as they are: do not repeat, change or contradict them, and do not use "
    "their clause or rule ids. A tool they already permit needs no permission from these passages unless a passage "
    "grants it. `part.before` holds the clauses and rules the earlier wording of these passages had: where a "
    "sentence still says what it said, or a changed version of it, keep its clause id and rule ids and change only "
    "what the new wording changes. A clause there whose sentence is not in the passages was removed from the policy: "
    "leave it out.")


def segments(text: str) -> list[tuple[int, int, int]]:
    """The sentences of a policy as (start, end, paragraph): each heading, each list item and each sentence of a
    paragraph, without the spaces around it. Lines of a paragraph are one text, however they are wrapped."""
    found = []
    for number, block in enumerate(re.finditer(r"[^\n]*\S[^\n]*(?:\n[^\n]*\S[^\n]*)*", text)):
        groups: list[list[int]] = []
        for line in re.finditer(r"[^\n]+", block.group()):
            start, end = block.start() + line.start(), block.start() + line.end()
            if (not groups or re.match(r"\s*(?:#|[-*+]\s|\d+[.)]\s)", line.group())
                    or text[groups[-1][0]:groups[-1][1]].lstrip().startswith("#")):
                groups.append([start, end])
            else:
                groups[-1][1] = end
        for start, end in groups:
            cuts = [start + match.end() for match in re.finditer(r"[.!?][\"')\]]*(?=\s)", text[start:end])]
            for begin, stop in zip([start, *cuts], [*cuts, end]):
                piece = text[begin:stop]
                if piece.strip():
                    found.append((begin + len(piece) - len(piece.lstrip()), begin + len(piece.rstrip()), number))
    return found


def words(text: str) -> str:
    """A sentence as its words: no heading or list marker, no emphasis, one space between words."""
    text = re.sub(r"^\s*(?:#+|[-*+]|\d+[.)])\s+", "", text)
    return " ".join(re.sub(r"[*`]+|(?<!\w)_+|_+(?!\w)", "", text).split())


def _matched(old: list[str], new: list[str]) -> dict[int, int]:
    """Old sentence index to new sentence index for every sentence found again: in order first, then moved ones."""
    found: dict[int, int] = {}
    for tag, old_start, old_end, new_start, _ in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            found.update({old_start + offset: new_start + offset for offset in range(old_end - old_start)})
    free: dict[str, list[int]] = {}
    for index, text in enumerate(new):
        if index not in found.values():
            free.setdefault(text, []).append(index)
    for index, text in enumerate(old):
        if index not in found and free.get(text):
            found[index] = free[text].pop(0)
    return found


def vocabulary() -> dict[str, Any]:
    """What the compiler was told of the active vocabulary: a hash per fact (type, meaning, values), per tool (what
    it does, the facts its calls carry), and one for the prerequisites and platform constraints."""
    schema = domain_schema()
    sha = lambda value: hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8")).hexdigest()
    tools = schema.get("tool_descriptions") or schema.get("tool_schemas") or {}
    return {"domain": active_domain(),
            "facts": {fact: sha([kind, (schema.get("fact_descriptions") or {}).get(fact),
                                 (schema.get("fact_values") or {}).get(fact)])
                      for fact, kind in sorted(schema["fact_types"].items())},
            "tools": {tool: sha([text, (schema.get("tool_facts") or {}).get(tool)]) for tool, text in sorted(tools.items())},
            "constraints": sha([schema.get("prerequisite_facts"), schema.get("platform_constraints")])}


def differences(before: dict[str, Any], now: dict[str, Any]) -> list[str]:
    """How the vocabulary `now` differs from the one recorded `before`, in words."""
    found = [] if before.get("domain") == now["domain"] else [f"the domain is {now['domain']}, was {before.get('domain')}"]
    for kind in ("facts", "tools"):
        was, is_ = before.get(kind) or {}, now[kind]
        found += [f"{kind[:-1]} {name} {change}" for name, change in sorted(
            [*((name, "added") for name in is_.keys() - was.keys()), *((name, "removed") for name in was.keys() - is_.keys()),
             *((name, "redefined") for name in is_.keys() & was.keys() if is_[name] != was[name])])]
    if before.get("constraints") != now["constraints"]:
        found.append("the prerequisites or platform constraints changed")
    return found


def derived(rule: dict[str, Any]) -> bool:
    """Whether the host added the rule from its clause's permissions (`analysis.tighten`): it is derived again."""
    return str(rule["rule_id"]).startswith(f"{rule['clause_id']}.only")


def _written(rules: list[dict[str, Any]], clause_id: str) -> list[dict[str, Any]]:
    return [{key: rule[key] for key in RULE_FIELDS} for rule in rules if rule["clause_id"] == clause_id and not derived(rule)]


def plan(folder: str | Path, source: SourceDocument) -> dict[str, Any]:
    """What of the bundle in `folder` the new document `source` can keep, and what has to be compiled again.

    {"full": why} when nothing can be reused. Otherwise "kept" (the draft payload of the clauses and rules kept,
    anchored in `source`), "passages" ((start, end) in `source` of what is compiled again), "before" (the clauses the
    passages replace, with their rules), "draft" (the previous draft), "sentences" (reused; compiled again; removed:
    old sentences not found again beyond the new ones that took their place),
    "check" (resolved clauses kept beside a change), "review_log" and "notes". Call it inside `use_domain(...)`."""
    folder = Path(folder)
    if not (folder / "draft.json").is_file() or not (folder / "source.json").is_file():
        raise ValueError(f"{folder} is not a bundle: give the folder an earlier `policyguard compile` wrote")
    was = SourceDocument.model_validate_json((folder / "source.json").read_bytes())
    notes: list[str] = []
    if was.document_id != source.document_id:
        return {"full": f"the previous bundle is of document {was.document_id!r}, not {source.document_id!r}"}
    recorded = folder / VOCABULARY_FILE
    if recorded.is_file():
        changed = differences(json.loads(recorded.read_text(encoding="utf-8")), vocabulary())
        if changed:
            return {"full": "the vocabulary changed: " + "; ".join(changed)}
    else:
        notes.append("the previous bundle does not record its vocabulary; its rules were checked against the current one")
    try:
        before = PolicyDraft.model_validate(json.loads((folder / "draft.json").read_text(encoding="utf-8")))
        validate_draft(before, was)
    except ValueError as error:
        return {"full": f"the previous rules do not fit the current vocabulary: {' '.join(str(error).split())[:400]}"}
    log_file = folder / "review_log.json"
    log = json.loads(log_file.read_text(encoding="utf-8")) if log_file.is_file() else []
    resolved = {entry["clause_id"] for entry in log if not entry.get("superseded")}
    old, new = segments(was.text), segments(source.text)
    old_words, new_words = [words(was.text[a:b]) for a, b, _ in old], [words(source.text[a:b]) for a, b, _ in new]
    found = _matched(old_words, new_words)
    payload = before.model_dump(mode="json")
    cited = {clause["clause_id"]: [index for index, (start, end, _) in enumerate(old)
                                   if start < clause["source"]["end"] and clause["source"]["start"] < end]
             for clause in payload["clauses"]}
    dirty = set(range(len(new))) - set(found.values())
    leans = lambda index, sentences, text: (0 < index < len(sentences) and sentences[index][2] == sentences[index - 1][2]
                                            and LEANS.match(text[index]) is not None)
    check: set[str] = set()
    dropped: set[str] = set()

    def lean(index: int) -> bool:
        """Compile the sentence at `index` again, as it leans on a change, unless a person resolved its clause."""
        held = {clause_id for clause_id, places in cited.items() if clause_id in resolved and clause_id not in dropped
                and any(found.get(place) == index for place in places)}
        check.update(held)
        if held or index in dirty:
            return False
        dirty.add(index)
        return True

    for index in range(len(old)):
        if index not in found and index + 1 in found and leans(index + 1, old, old_words):
            lean(found[index + 1])
    while True:
        grew = False
        for clause_id, places in cited.items():
            targets = [found[place] for place in places if place in found]
            whole = len(targets) == len(places) > 0 and targets == list(range(targets[0], targets[0] + len(targets)))
            if clause_id not in dropped and not (whole and not dirty & set(targets)):
                dropped.add(clause_id)
                dirty |= set(targets)
                grew = True
        for index in sorted(dirty):
            if leans(index + 1, new, new_words) and index + 1 not in dirty:
                grew = lean(index + 1) or grew
        if not grew:
            break
    check -= dropped
    passages: list[list[int]] = []
    for index in sorted(dirty):
        if passages and passages[-1][2] == index - 1:
            passages[-1][1:] = [new[index][1], index]
        else:
            passages.append([new[index][0], new[index][1], index])
    kept_clauses = []
    for clause in payload["clauses"]:
        if clause["clause_id"] in dropped:
            continue
        places = [found[place] for place in cited[clause["clause_id"]]]
        moved = new[places[0]][0] - old[cited[clause["clause_id"]][0]][0]
        clause["source"] = _anchored(clause["source"], moved, source, new[places[0]][0], new[places[-1]][1])
        kept_clauses.append(clause)
    spans = {clause["clause_id"]: clause["source"] for clause in kept_clauses}
    kept_rules = [{**rule, "source": spans[rule["clause_id"]]} for rule in payload["rules"]
                  if rule["clause_id"] in spans and not derived(rule)]
    return {"kept": {"change_rationale": payload["change_rationale"], "clauses": kept_clauses, "rules": kept_rules},
            "passages": [[start, end] for start, end, _ in passages],
            "before": [{"clause_id": clause["clause_id"], "sentence": clause["source"]["quote"],
                        "disposition": clause["disposition"], "rules": _written(payload["rules"], clause["clause_id"])}
                       for clause in payload["clauses"] if clause["clause_id"] in dropped],
            "draft": before, "review_log": log, "notes": notes, "check": sorted(check),
            "sentences": {"reused": len(new) - len(dirty), "compiled": len(dirty),
                          "removed": max(0, (len(old) - len(found)) - (len(new) - len(found)))}}


def _anchored(span: dict[str, Any], moved: int, source: SourceDocument, start: int, end: int) -> dict[str, Any]:
    """The span of a kept clause in the new document, whose sentences now stand at `start`..`end`, `moved` characters
    from where they stood: the same quote moved with them; else the quote within those sentences, verbatim or
    whatever the spacing, list markers or emphasis; else the whole of those sentences."""
    quote = span["quote"]
    if source.text[span["start"] + moved:span["end"] + moved] == quote:
        span = {"quote": quote, "start": span["start"] + moved, "end": span["end"] + moved}
    else:
        span = anchor_quotes({"quote": quote}, source, (start, end))
    if not (span["start"] >= start and span["end"] <= end and source.text[span["start"]:span["end"]] == span["quote"]):
        span = {"quote": source.text[start:end], "start": start, "end": end}
    return {"document_id": source.document_id, "document_sha256": source.sha256, "start": span["start"],
            "end": span["end"], "quote": span["quote"]}


def packet(asked: dict[str, Any], kept: dict[str, Any], passages: list[list[int]], before: list[dict[str, Any]],
           source: SourceDocument) -> dict[str, Any]:
    """The compiler's packet `asked` turned into one for the changed passages: the whole policy to read, the
    passages to compile, what the rest of the policy already compiled to, and what the passages had before."""
    compiled = [{"clause_id": clause["clause_id"], "sentence": clause["source"]["quote"],
                 "disposition": clause["disposition"], "affected_tools": clause["affected_tools"],
                 "rules": _written(kept["rules"], clause["clause_id"])} for clause in kept["clauses"]]
    asked = {key: value for key, value in asked.items() if key != "packet_sha256"}
    asked.update(instructions=f"{asked['instructions'].rstrip()}\n\n{INSTRUCTION}",
                 context={**asked["context"], "part": {"passages": [source.text[start:end] for start, end in passages],
                                                       "compiled": compiled, "before": before}})
    return {**asked, "packet_sha256": digest(asked)}


def pinned(payload: Any, kept: dict[str, Any], passages: list[list[int]], source: SourceDocument) -> Any:
    """A compiler answer for the changed passages as a whole draft: the kept clauses and rules exactly as they are,
    with the answer's clauses of the passages beside them. A clause of the answer whose quote stands outside the
    passages is dropped with its rules, and so is a rule for a kept clause; a clause or rule id the answer shares with
    a kept one is renamed. Applied to a whole draft it gives that draft back, its derived rules left out."""
    if not isinstance(payload, dict) or not isinstance(payload.get("clauses"), list) or not isinstance(payload.get("rules"), list):
        return payload
    clause_ids = {clause["clause_id"] for clause in kept["clauses"]}
    taken = clause_ids | {rule["rule_id"] for rule in kept["rules"]}
    inside = lambda span: any(span["start"] < end and start < span["end"] for start, end in passages)
    fresh = lambda name: next(f"{name}-{count}" for count in range(2, 10**6) if f"{name}-{count}" not in taken)
    clauses, renamed, gone = [], {}, set()
    for clause in payload["clauses"]:
        if not isinstance(clause, dict) or not isinstance(clause.get("source"), dict):
            clauses.append(clause)
            continue
        span = next((found for found in (anchor_quotes(clause["source"], source, (passage[0], passage[1]))
                                         for passage in passages)
                     if _located(found, source) and inside(found)), None) or anchor_quotes(clause["source"], source)
        identifier = clause.get("clause_id")
        if _located(span, source) and not inside(span):
            gone.add(identifier)
            continue
        if identifier in taken:
            renamed[identifier] = fresh(identifier)
            taken.add(renamed[identifier])
        clauses.append({**clause, "source": span, "clause_id": renamed.get(identifier, identifier)})
    rules = []
    for rule in payload["rules"]:
        if not isinstance(rule, dict):
            rules.append(rule)
            continue
        owner = rule.get("clause_id")
        if owner in gone or (owner in clause_ids and owner not in renamed):
            continue
        if rule.get("rule_id") in taken:
            taken.add(name := fresh(rule["rule_id"]))
            rule = {**rule, "rule_id": name}
        rules.append({**rule, "clause_id": renamed.get(owner, owner)})
    order = lambda clause: clause["source"]["start"] if isinstance(clause, dict) and _located(clause.get("source"), source) else len(source.text)
    every = sorted([*kept["clauses"], *clauses], key=order)
    place = {clause["clause_id"]: position for position, clause in enumerate(every) if isinstance(clause, dict)}
    return {**payload, "clauses": every, "rules": sorted([*kept["rules"], *rules], key=lambda rule: place.get(
        rule.get("clause_id"), len(place)) if isinstance(rule, dict) else len(place))}


def _located(span: Any, source: SourceDocument) -> bool:
    return (isinstance(span, dict) and type(span.get("start")) is int and type(span.get("end")) is int
            and source.text[span["start"]:span["end"]] == span.get("quote"))


def changes(before: PolicyDraft, after: PolicyDraft) -> dict[str, Any]:
    """The clauses and rules of `after` against those of `before`, matched by id: kept as they were (wherever the
    sentence now stands, however it is spaced or emphasised), changed, added and removed."""
    clauses = lambda draft: {item.clause_id: [re.findall(r"\w+", item.source.quote), item.disposition,
                                              sorted(item.affected_tools), item.scope_known, item.clarification]
                             for item in draft.clauses}
    rules = lambda draft: {item.rule_id: item.model_dump(mode="json", exclude={"source"}) for item in draft.rules}
    found: dict[str, Any] = {}
    for kind, read in (("clauses", clauses), ("rules", rules)):
        was, now = read(before), read(after)
        found[kind] = {"kept": sum(was[name] == now[name] for name in now.keys() & was.keys()),
                       "changed": sorted(name for name in now.keys() & was.keys() if was[name] != now[name]),
                       "added": sorted(now.keys() - was.keys()), "removed": sorted(was.keys() - now.keys())}
    return found
