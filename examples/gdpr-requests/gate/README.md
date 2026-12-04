# Policy gate: gdpr-requests

Made by `policyguard init` from `../policy.md`. Run the commands below from this folder.

| File | What it holds |
|---|---|
| `vocabulary.json` | The tool schemas and the facts read from your state and session: `--domain-file` |
| `bundle/` | The compiled rules: `--draft`. `bundle/open_clauses.json` lists what still goes to a person |
| `cases.json`, `cases.md` | The calls that show what each rule decides, not signed yet |
| `run.sh` | The HTTP gate |
| `init.json` | What `policyguard init` did and what was decided |

## Run the gate

`./run.sh` starts the HTTP gate with these files and passes on the options given after it (`--state-file STATE.json`).

### HTTP gate, for an agent in any language

```bash
policyguard gate --domain-file vocabulary.json --draft bundle --state-file STATE.json --log guard-log.sqlite3
```

Then POST /decide {"conversation", "tool", "arguments"} for each call the agent proposes, and POST /executed {"decision_id"} once an allowed call ran. STATE.json is the host's records as the state schema describes them, read again when it changes; --state module:function names a function that returns them instead.

### MCP proxy, in front of the MCP server the agent uses

```bash
policyguard mcp-proxy --domain-file vocabulary.json --draft bundle --state-file STATE.json --session '{"request_id": "dsr_104", "identity_confirmed": false, "today": "2026-12-04"}' --log guard-log.sqlite3 -- <the command that starts your MCP server>
```

Put this command where the agent's MCP client starts the server.

### Python, in the agent's own loop

```python
from policyguard import Conversation, Guard

guard = Guard.from_files('vocabulary.json', 'bundle', log='guard-log.sqlite3')
conversation = Conversation({'request_id': 'dsr_104', 'identity_confirmed': False, 'today': '2026-12-04'})
decision = guard.decide_call('get_request', {'request_id': 'dsr_104'}, state=state, session=conversation)
if decision["kind"] == "ALLOW":
    ...  # run get_request
    guard.executed(decision, conversation)
else:
    reply_to_agent(guard.feedback(decision))  # names the rule and quotes the policy sentence
```

`state` is the host's records, as for the gate.

## Open items

Until each is answered, the calls it holds go to a person:

- `art18-3` (lift_restriction, inform_data_subject): The clause requires that the data subject be informed before the restriction of processing is lifted. The lift_restriction tool lacks a fact recording whether an inform_data_subject call with about='restriction_lifting' has occurred. A missing boolean fact 'data_subject_informed' on lift_restriction calls would capture this state.

```bash
policyguard resolve --domain-file vocabulary.json --draft bundle --clause ID \
    --config nvidia-nemotron --answer "..."   # or --dismiss, or --allow --sentence "..." / --refuse
```

## Sign the cases

Read `cases.md`, then:

```bash
policyguard cases-sign --cases cases.json --by NAME
```

## When the policy changes

```bash
policyguard compile --source ../policy.md --document-id gdpr-requests --config nvidia-nemotron \
    --database runs/compile-next.sqlite3 --samples 3 --domain-file vocabulary.json --previous bundle \
    --cases cases.json --output bundle-2
```

Only the sentences that changed are compiled again, and the signed cases are decided against the new bundle: the command exits non-zero when one is decided otherwise.
