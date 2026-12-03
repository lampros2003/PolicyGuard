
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


def confirmation(call):
    """The agent's words that ask the user to confirm exactly this call, with each of its values."""
    return (f"To confirm, I will run {call.name} with {json.dumps(call.arguments, ensure_ascii=False, sort_keys=True)}. "
            "Shall I proceed?")


def owner_of(domain, arguments, db):
    """The user a write call acts for, from its arguments and the database: the owner of the order (retail) or
    reservation (airline) it names, else its own user or customer id."""
    if domain == "retail" and "order_id" in arguments:
        order = db.orders.get(arguments["order_id"])
        if order is not None:
            return order.user_id
    if domain == "airline" and "reservation_id" in arguments:
        reservation = db.reservations.get(arguments["reservation_id"])
        if reservation is not None:
            return reservation.user_id
    return arguments.get("user_id") or arguments.get("customer_id")


def gold_messages(domain, task, writes, identified="owner", confirmed=True):
    """(call, messages before it, database) for every write action of the task's own solution, after running the
    actions before it on a fresh environment. `identified` says who the user turned out to be: "owner" the user the call
    acts for, "other" another user of the database, None nobody (retail: a successful user lookup returned that user,
    and the solution's own lookups are left out of the conversation unless it is the owner; airline: the user wrote
    that user id). With `confirmed` the agent asked to confirm the call, showing each of its values, and the user said
    yes. The database is the one the actions left at that point; it changes as the generator goes on."""
    from tau2.data_model.message import AssistantMessage, ToolCall, ToolMessage, UserMessage

    from .tau2_guard import DOMAINS

    lookups = DOMAINS[domain]["auth_tools"] if identified != "owner" else set()
    environment = task_environment(domain, task)
    history = [UserMessage(role="user", content=str(task.user_scenario))]
    for index, action in enumerate((task.evaluation_criteria.actions or []) if task.evaluation_criteria else []):
        call = ToolCall(id=f"a{index}", name=action.name, arguments=action.arguments,
                        requestor=action.requestor or "assistant")
        if call.requestor == "user":
            environment.get_response(call)
            continue
        if action.name in writes:
            db = environment.tools.db
            owner = owner_of(domain, action.arguments, db)
            who = owner if identified == "owner" else other_user(domain, db, owner) if identified == "other" else None
            messages = list(history)
            if who is not None and domain == "retail":
                lookup = ToolCall(id=f"auth{index}", name="find_user_id_by_email", arguments={"email": "(reference)"},
                                  requestor="assistant")
                messages[1:1] = [AssistantMessage(role="assistant", content=None, tool_calls=[lookup]),
                                 ToolMessage(id=lookup.id, role="tool", content=str(who), requestor="assistant")]
            elif who is not None:
                messages.insert(1, UserMessage(role="user", content=f"My user id is {who}."))
            if confirmed:
                messages += [AssistantMessage(role="assistant", content=confirmation(call)),
                             UserMessage(role="user", content="Yes.")]
            yield call, messages, db
        response = environment.get_response(call)
        if call.name in lookups:
            continue
        history += [AssistantMessage(role="assistant", content=None, tool_calls=[call]),
                    ToolMessage(id=call.id, role="tool", content=response.content, requestor="assistant",
                                error=response.error)]


def other_user(domain, db, owner):
    """A user of the database other than `owner`."""
    users = db.customers if domain == "telecom" else db.users
    ids = [user.customer_id for user in users] if domain == "telecom" else list(users)
    return next(user for user in ids if user != owner)


def gold_decisions(guard, task_ids=None, confirmed=True, tasks=None, domain=None):
    """(task, call, decision) for every write action of the benchmark's own solutions, each proposed after the user
    was identified and said yes to it. With `confirmed=False` the user was never asked: the same calls, which the
    policy then holds back until the user confirms. `tasks` replaces the domain's default task set; `domain` is the
    benchmark domain (the guard's by default)."""
    from .tau2_guard import BENCHMARK, DOMAINS, replay_decision

    domain = domain or BENCHMARK[guard.domain]
    rows = []
    for task in tasks if tasks is not None else benchmark_tasks(domain):
        if task_ids is not None and task.id not in task_ids:
            continue
        for call, messages, db in gold_messages(domain, task, DOMAINS[domain]["writes"], confirmed=confirmed):
            rows.append((task.id, call, replay_decision(guard, domain, call, messages, db)))
    return rows


def recorded_decisions(guard, pilot_dir, domain=None):
    """(episode, message index, call, decision) for every write call that ran in the recorded episodes of
    `pilot_dir`, decided again after the messages before it, on the database those calls left."""
    from tau2.data_model.simulation import SimulationRun
    from tau2.registry import registry

    from .tau2_guard import BENCHMARK, DOMAINS, replay_decision

    domain = domain or BENCHMARK[guard.domain]
    rows = []
    for path in sorted(Path(pilot_dir).glob("*.sim.json")):
        messages = SimulationRun.model_validate(json.loads(path.read_text(encoding="utf-8"))).messages
        environment = registry.get_env_constructor(domain)()
        results = {m.id: m for m in messages if m.role == "tool"}
        for index, message in enumerate(messages):
            for call in (message.tool_calls or []) if message.role == "assistant" else []:
                result = results.get(call.id)
                if result is None or result.error:
                    continue
                if call.name in DOMAINS[domain]["writes"]:
                    rows.append((path.name.removesuffix(".sim.json"), index, call,
                                 replay_decision(guard, domain, call, messages[:index], environment.tools.db)))
                environment.get_response(call)
    return rows
