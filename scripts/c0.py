
import hashlib
import json

TRUE = {"op": "eq", "left": {"literal": True}, "right": {"literal": True}}


def _compare(op, name, value):
    return {"op": op, "left": {"fact": name}, "right": {"literal": value}}


def fact(name, value):
    return _compare("eq", name, value)


def lt(name, value):
    return _compare("lt", name, value)


def gt(name, value):
    return _compare("gt", name, value)


def ge(name, value):
    return _compare("ge", name, value)


def every(*operands):
    return {"op": "all", "operands": list(operands)}


def either(*operands):
    return {"op": "any", "operands": list(operands)}


def no(operand):
    return {"op": "not", "operand": operand}


class Draft:
    """Clauses quote a unique span of the source document; each rule reuses its clause's source span."""

    def __init__(self, document_id, source, max_tools=None):
        raw = source.read_bytes()
        self.document_id, self.text, self.sha = document_id, raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()
        self.max_tools, self.clauses, self.rules = max_tools, [], []

    def clause(self, cid, quote, tools, disposition="SUPPORTED"):
        assert self.text.count(quote) == 1 and (self.max_tools is None or len(tools) <= self.max_tools), quote
        start = self.text.index(quote)
        self.clauses.append({"clause_id": cid, "source": {"document_id": self.document_id, "document_sha256": self.sha,
                                                          "start": start, "end": start + len(quote), "quote": quote},
                             "mechanisms": ["AUTHORIZATION"] if disposition == "SUPPORTED" else ["NON_NORMATIVE"],
                             "disposition": disposition, "affected_tools": tools, "scope_known": True,
                             "clarification": None})

    def rule(self, rid, cid, tools, kind, when, requirement=None):
        source = next(c["source"] for c in self.clauses if c["clause_id"] == cid)
        self.rules.append({"rule_id": rid, "clause_id": cid, "tools": tools, "kind": kind, "source": source,
                           "when": when, "requirement": requirement})

    def tools_of(self, cid):
        return next(c["affected_tools"] for c in self.clauses if c["clause_id"] == cid)

    def write(self, out, root, header, ensure_ascii=False):
        out.write_text(json.dumps({**header, "draft": {"clauses": self.clauses, "rules": self.rules,
                                                        "change_rationale": None}},
                                  indent=1, ensure_ascii=ensure_ascii) + "\n", encoding="utf-8", newline="\n")
        print(len(self.clauses), "clauses,", len(self.rules), "rules ->", out.relative_to(root))
