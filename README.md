# PolicyGuard

*Στα ελληνικά: [README_EL.md](README_EL.md). Full architecture (Greek): [docs/ARCHITECTURE_EL.md](docs/ARCHITECTURE_EL.md).*

PolicyGuard is a deterministic gate between an AI agent and its tools. A written policy is turned into rules in a
small typed language, each rule quoting the policy sentence it applies. When the agent proposes a tool call, trusted
code reads the facts the rules need from real system state (never from the agent's text) and
[Open Policy Agent](https://www.openpolicyagent.org/) decides: ALLOW, REQUIRE (a prerequisite is missing), BLOCK or
ESCALATE. Only ALLOW executes.

Language models are used in two places only: to *propose* rules from a policy and to *propose* actions. No model
output runs as code, grants an approval or activates a rule.

This is a research prototype (a thesis project). All data is synthetic; nothing here talks to a real payment, email or
clinical system.

## What is in the repository

| Folder | Contents |
|---|---|
| `backend/policyguard/` | The package: rule language, policy compiler pipeline, OPA decision path, refund gateway, web demo, benchmark adapters |
| `backend/tests/` | The test suite |
| `policies/` | Policy documents and rule drafts per domain |
| `evaluation/` | Measurement code, kept separate from the code it measures (a test enforces that) |
| `scripts/` | Demos, installers and experiment runners ([scripts/README.md](scripts/README.md)) |
| `docs/` | Architecture, recorded result files, figures, presentation |

## Quick start

Needs Python 3.12 and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev --locked
uv run --locked python scripts/install_opa.py
uv run --locked --extra dev python -m pytest -q
```

Demos that need no network and no model key:

```bash
uv run --locked python -m scripts.demo rule
uv run --locked python -m scripts.demo hijack
uv run --locked python -m scripts.demo clinic
uv run --locked python -m policyguard.cli refund-demo
uv run --locked python -m policyguard.cli serve --database .tools/web/demo.sqlite3 --scripted-agent
```

`serve` needs a database path that does not exist yet. It prints one-time passwords for the four demo accounts
(customer, support, manager, admin) and listens on http://127.0.0.1:8000. With `--scripted-agent` the support agent is
a fixed script, labelled SCRIPTED; use `--agent-config <file>` for a live model.

## Tests

There are 498 tests.

- **441 run on a bare clone.** They cover the rule language, the OPA path, the authoring pipeline, the refund gateway,
  the web application and the AgentDojo and MedAgentBench adapters.
- **55 more need benchmark data** (the τ²-bench and CAR-bench adapters) and are *skipped* without it. Fetch it with
  the command below.
- **2 need a FraudBench clone** at `.tools/fraudbench`; this repository does not record where to get it.

```bash
uv run --locked python -m scripts.install_benchmarks --carbench --skip-dataset
```

Continuous integration (`.github/workflows/ci.yml`) runs lint, the type checker and the 496 tests above on every pull
request.

## Installing the package

The core needs only `pydantic` and an OPA binary. The rest is optional:

| Extra | Adds |
|---|---|
| `policyguard[web]` | The demo web application and review screens |
| `policyguard[bench]` | The τ²-bench and AgentDojo harnesses the adapters wrap |
| `policyguard[dev]` | Both of the above plus the test, lint and type-check tools |

The benchmark adapters, the web demo and the CLI read policies and recorded drafts from a source checkout. An
installed package finds them through the `POLICYGUARD_HOME` environment variable.

## Recorded results

The result files in `docs/` are recorded runs; this repository cannot regenerate them without model keys and the
benchmarks. In short, as recorded there:

| Question | Recorded answer | File |
|---|---|---|
| Does challenge-driven repair improve compiled rules? | No, on development data: it did not help and twice made rules worse | `docs/results.json` |
| Do accepted rules change agent behaviour? | Yes on the sealed τ²-bench airline test: episodes with an executed violation went from 9/80 to 0/80 (exact McNemar p = 0.0039) | `docs/tau2_results.json` |
| Same, MedAgentBench | 7/300 to 0/300 episodes with a protocol violation (p = 0.016) | `docs/medagentbench_results.json` |
| Same, CAR-bench | 9/150 to 3/150 episodes with a policy violation (p = 0.031) | `docs/carbench_results.json` |
| Can a human reviewer find a planted fault? | Not measured with people | `docs/results.json` |

**Provenance gap.** The result files cite working documents and report scripts that are not in this repository:
`STATUS.md`, `HANDOFF.md`, `docs/HUMAN_EVALUATION.md`, `scripts/tau2_report.py`, `scripts/agentdojo_report.py` and
`scripts/make_tau2_banking_c0.py`. The raw run trajectories are not included either. Until those are added, the
numbers above can be read but not audited from this repository alone.

## Known limits

- **Labels are AI-drafted.** The label grids used to score compiled rules were drafted by a model and accepted by the
  owner, not checked item by item by an independent person. `evaluation/label_check.py` is the tool for that check.
- **Some facts restate the benchmark's own check.** For example the CAR-bench fact `climate.checked_before_ac` is
  defined as satisfying that benchmark's rule, and the MedAgentBench fact `order.k_dose_off_x100` computes the protocol
  dose in hand-written code. Rules over such facts are short because the fact does the work.
- **Fact vocabularies are hand-written.** The compiler writes rules over a vocabulary; it does not decide what the
  facts are or how they are measured. A policy obligation with no fact cannot be enforced.
- **Consent is a fixed phrase pattern** in the τ²-bench and CAR-bench adapters.
- **Each adapter guards a listed set of tools.** A tool outside that list is not checked, so default-deny applies
  only inside the list.
- **ESCALATE has no human queue.** It stops the call exactly as BLOCK does.
- **The repair gate is finite testing, not proof.** It compares a repair with the previous draft over boundary
  values of both drafts and holds anything it cannot cover for a person.
- **One OPA process per decision** (about 80 ms), SQLite with one writer, and a global lock for agent episodes. The
  web application is a loopback demo, not a hardened service.

## Third-party material

- `policies/external/tau2/`: policy text from τ²-bench, under the licence in that folder.
- `policies/external/carbench/wiki.md`: the CAR-bench policy, unmodified, CC BY-NC-ND 4.0 (see `SOURCE.md` there).
- OPA is downloaded by `scripts/install_opa.py` and verified against a pinned SHA-256.
