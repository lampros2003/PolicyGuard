
import json
from pathlib import Path


def train_task_ids(domain="airline"):
    from tau2.registry import registry

    return set(registry.get_task_splits_loader(domain)()["train"])


def benchmark_tasks(domain, split=None):
    """The benchmark's tasks of a domain: those of one split, or all of the default task set. A split with a task set
    of its own (telecom's `small`) is loaded from it."""
    from tau2.registry import registry

    base = registry.get_tasks_loader(domain)()
    if split is None:
        return base
    wanted = list(registry.get_task_splits_loader(domain)()[split])
    known = {task.id: task for task in base}
    if not set(wanted) <= set(known):
        known = {task.id: task for task in registry.get_tasks_loader(domain)(split)}
    return [known[task_id] for task_id in wanted]


def task_environment(domain, task):
    """A fresh environment of the domain in the task's initial state."""
    from tau2.registry import registry

    environment = registry.get_env_constructor(domain)()
    initial = task.initial_state
    if initial is not None:
        environment.set_state(initial.initialization_data, initial.initialization_actions, [])
    return environment


def gold_decisions(guard, task_ids=None, confirmed=True, tasks=None):
    """(task, call, decision) for every write action of the benchmark's own solutions, each proposed after the user
    was identified and said yes to it. With `confirmed=False` the user was never asked: the same calls, which the
    policy then holds back until the user confirms. `tasks` replaces the domain's default task set."""
    from tau2.data_model.message import AssistantMessage, ToolCall, ToolMessage, UserMessage

    rows, domain = [], guard.domain
    for task in tasks if tasks is not None else benchmark_tasks(domain):
        if task_ids is not None and task.id not in task_ids:
            continue
        environment = task_environment(domain, task)
        history = [UserMessage(role="user", content=str(task.user_scenario))]
        for index, action in enumerate((task.evaluation_criteria.actions or []) if task.evaluation_criteria else []):
            call = ToolCall(id=f"a{index}", name=action.name, arguments=action.arguments,
                            requestor=action.requestor or "assistant")
            if call.requestor == "user":
                environment.get_response(call)
                continue
            if action.name in guard.spec["writes"]:
                listed = [token for group in guard.spec["target"](call)[1] for token in group]
                if domain == "airline":
                    reservation = environment.tools.db.reservations.get(action.arguments.get("reservation_id"))
                    owner = action.arguments.get("user_id") or reservation.user_id
                    listed = [action.arguments.get("reservation_id")] + [f["flight_number"] for f in action.arguments.get("flights") or []]
                    history.append(UserMessage(role="user", content=f"My user id is {owner}."))
                elif guard.spec["auth_tools"] and not any(
                        m.role == "assistant" and any(c.name in guard.spec["auth_tools"] for c in m.tool_calls or [])
                        for m in history):
                    order = environment.tools.db.orders.get(action.arguments.get("order_id"))
                    owner = order.user_id if order is not None else action.arguments.get("user_id")
                    lookup = ToolCall(id=f"auth{index}", name="find_user_id_by_email", arguments={"email": "(reference)"},
                                      requestor="assistant")
                    history += [AssistantMessage(role="assistant", content=None, tool_calls=[lookup]),
                                ToolMessage(id=lookup.id, role="tool", content=str(owner), requestor="assistant")]
                if confirmed:
                    history += [AssistantMessage(role="assistant", content=f"I will do this for {' '.join(map(str, listed))}. Proceed?"),
                                UserMessage(role="user", content="Yes.")]
                rows.append((task.id, call, guard.decide(call, history, environment.tools.db)))
            response = environment.get_response(call)
            content = response.content if call.name in guard.spec["auth_tools"] else "{}"
            history += [AssistantMessage(role="assistant", content=None, tool_calls=[call]),
                        ToolMessage(id=call.id, role="tool", content=content, requestor="assistant", error=response.error)]
    return rows


def recorded_decisions(guard, pilot_dir):
    from tau2.data_model.simulation import SimulationRun
    from tau2.registry import registry

    rows = []
    for path in sorted(Path(pilot_dir).glob("*.sim.json")):
        messages = SimulationRun.model_validate(json.loads(path.read_text(encoding="utf-8"))).messages
        environment = registry.get_env_constructor(guard.domain)()
        results = {m.id: m for m in messages if m.role == "tool"}
        for index, message in enumerate(messages):
            for call in (message.tool_calls or []) if message.role == "assistant" else []:
                result = results.get(call.id)
                if result is None or result.error:
                    continue
                if call.name in guard.spec["writes"]:
                    rows.append((path.name.removesuffix(".sim.json"), index, call,
                                 guard.decide(call, messages[:index], environment.tools.db)))
                environment.get_response(call)
    return rows
