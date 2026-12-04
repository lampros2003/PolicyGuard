# Scripts

Run from the project root as `uv run --locked python -m scripts.<name>`.
These are the scripts the demo and the test suite use. Scripts that only rebuilt stored artifacts were removed.

## Demo

| Script | Purpose |
|---|---|
| `demo.py` | Stage demo: `rule`, `hijack`, `clinic` (`--el` for Greek) |
| `install_opa.py` | Install the checksum-pinned OPA binary into `.tools` |
| `install_benchmarks.py` | Fetch the pinned τ²-bench data (and, with `--carbench`, CAR-bench) into `.tools`; without it the benchmark adapter tests are skipped |

## Shared support

| Script | Purpose |
|---|---|
| `tau2_run.py` | OPA path and model helpers used by `demo.py` and the tests |
| `agent_episode.py` | Drive the refund demo chain through the web routes |
| `carbench_run.py` | CAR-bench harness |
| `carbench_known_good.py` | Command line for the CAR-bench reference replay (`policyguard.benchmarks.carbench_replay`) |

## Test harness

| Script | Purpose |
|---|---|
| `agentdojo_adaptive.py` | Policy-aware AgentDojo attack |
| `c0.py`, `make_carbench_c0.py` | C0 draft builder and CAR-bench coverage check |
| `compile_policy.py` | Compile a policy draft |
| `compiler_eval.py` | Compile a label grid's policy as `policyguard compile` does, with a live model, and score the delivered draft and each compile on the grid and on the write actions of the benchmark's own solutions; `--bundle` scores a bundle that exists, `--against` compares it with a recorded draft on every input that separates the two |
| `ablations.py` | What each part adds, measured by taking it away: `compile` compiles a τ²-bench policy and keeps the run folder with each compile's own draft; `build` scores three compiles against one, each step after the compiles (consensus pick, settling, clauses asked again) against one compile's own draft, the bundles with a person's answers against the same bundles before them (`docs/ablations/unanswered`), and the live arm R3 against R3b (bare refusals), into `docs/ablations.json` |
| `fraudbench.py` | FraudBench tasks and runs |
| `rq2_pilot.py` | First R1 vs R2 support-agent pilot |
| `rq3_pilot.py`, `rq3_simulated.py` | Human-review protocol tooling and its model stand-ins |
| `tau2_pilot.py` | τ²-bench tasks with a live agent and a live simulated user, once without the gate (R1) and once with it enforcing (R2 the recorded draft, R3 `--draft`: a recorded draft or the bundle folder of a compile; the gate is `Guard` with the domain's declared facts, `policies/external/tau2/<domain>-facts.json`, deciding in the agent's process, and a refused call returns the guard's feedback), or R3b: R3 with a bare refusal ("This call is not permitted by policy.") in place of the guard's feedback, or with a model judging each write call against the policy text in the gate's place (R5, `--judge-model`), or with a guardrail model rating each write call (R6, `--guard-model`: `content-safety` takes the policy text as its custom policy, `safety-guard` applies its own safety taxonomy); `--model` and `--user-model` pick the models; `--split` takes any split of the domain (telecom: `small`, `train`, `test`); the summary gives task success, violations, refusals and the median time of a decision per arm |
| `tau2_launch.py` | Every task of a domain's splits in chosen arms for one trial number, over `--processes` pilot processes; repeating the launch with the same `--out` runs only the episodes not yet recorded there; with `--stop-after-errors N` a process stops after N episodes in a row lost to connection or rate-limit errors, so that an outage of a model's endpoint leaves its tasks to the next launch |
| `tau2_fact_parity.py` | The declared τ²-bench facts against the facts the gate logged in recorded runs: each logged write call is decided again after its episode is replayed up to it, and the report counts per domain and fact where both agree and lists every disagreement (`--json` writes them all) |
| `tau2_results.py` | The results file of live τ²-bench runs from their run folders and a spec (`evaluation/tau2_compiled_results_spec.json` builds `docs/tau2_compiled_results.json`): per arm counts and rates with task-clustered 95% intervals, violations by rule, refusals, time and tokens per decision; per pair of arms the exact McNemar test and the exact sign test over tasks; a block can count one agent model's episodes and name the pairs to compare, and a spec's `sections` (runs made together) are also summed up per agent model, domain and arm; `--check` shows an earlier file's values are all repeated |
