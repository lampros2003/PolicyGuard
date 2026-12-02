
import hmac
import json
import re
import secrets
import time
from pathlib import Path

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.middleware.sessions import SessionMiddleware

from ..benchmarks import compiled_review
from . import review_view
from ..agent_loop import DEFAULT_OPTIONS, AgentRunner
from ..agents import digest, dispatch
from ..demo import consultant_message, seed_disclosure_demo
from ..gateway import Gateway
from ..lowering import lower
from ..reference import describe
from ..models import PolicyDraft, SourceDocument
from ..paths import DOCS
from ..review import DraftReview, compatible
from ..policy import OpaPolicy
from ..store import Store

TEMPLATES = Jinja2Templates(Path(__file__).parent / "templates")
STATIC = Path(__file__).parent / "static"
TEMPLATES.env.filters["describe"] = describe
RESULTS = DOCS / "results.json"
TAU2_RESULTS = DOCS / "tau2_results.json"
EPISODES = DOCS / "episodes"
EPISODE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
HOMES = {"customer": "/customer", "support": "/support", "manager": "/manager", "policy_admin": "/admin"}
LOGIN_ACTORS = ("customer", "support", "manager", "admin")
_RUNTIME = ("OPERATION", "DECISION", "CONFIRMATION", "APPROVAL_REQUEST", "APPROVAL_APPROVED",
            "APPROVAL_DENIED", "APPROVAL_REVOKED", "REFUND", "NOTIFICATION", "MESSAGE_SENT", "FAILURE", "FINISH",
            "ESCALATION", "ESCALATION_RESOLVED")
TIMELINE_KINDS = {"customer": ("CONFIRMATION", "REFUND", "NOTIFICATION"),
                  "manager": _RUNTIME, "support": _RUNTIME, "policy_admin": None}


class LoginRequired(Exception):
    pass


def tau2_report():
    return json.loads(TAU2_RESULTS.read_text(encoding="utf-8")) if TAU2_RESULTS.is_file() else {"groups": []}


def create_app(store, policy, clock, transport, passwords, secret_key, policy_text="", agent_options=None,
               demo_resources=None):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    app.add_middleware(SessionMiddleware, secret_key=secret_key, same_site="strict", max_age=3600)
    app.state.store, app.state.clock, app.state.transport = store, clock, transport
    app.state.gateway = Gateway(store, policy, clock=clock)
    app.state.review = review = DraftReview(store, policy.backend, clock)
    app.state.runner = runner = transport and AgentRunner(
        store, app.state.gateway, transport, policy_text, clock=clock, **(agent_options or DEFAULT_OPTIONS))

    @app.exception_handler(LoginRequired)
    async def to_login(request, exc):
        return RedirectResponse("/login", status_code=303)

    async def check_csrf(request: Request):
        if request.method == "POST":
            sent = request.headers.get("x-csrf-token") or (await request.form()).get("csrf", "")
            expected = request.session.get("csrf", "")
            if not expected or not hmac.compare_digest(str(sent), expected):
                raise HTTPException(403, "CSRF check failed")

    async def current(request: Request):
        token = request.session.get("token")
        row = store.session_actor(token, clock()) if token else None
        if row is None:
            request.session.clear()
            raise LoginRequired()
        await check_csrf(request)
        return row

    def role(name):
        async def check(row=Depends(current)):
            if row["role"] != name:
                raise HTTPException(403, "Not available to this role")
            return row
        return check

    def render(request, template, **context):
        request.session.setdefault("csrf", secrets.token_urlsafe(32))
        return TEMPLATES.TemplateResponse(request, template, {"csrf": request.session["csrf"], **context})

    @app.get("/login")
    async def login_form(request: Request):
        return render(request, "login.html", actors=LOGIN_ACTORS, error=None)

    @app.post("/login")
    async def login(request: Request):
        await check_csrf(request)
        form = await request.form()
        actor_id, password = str(form.get("actor_id", "")), str(form.get("password", ""))
        expected = passwords.get(actor_id)
        if expected is None or not hmac.compare_digest(password.encode(), expected.encode()):
            return render(request, "login.html", actors=LOGIN_ACTORS, error="Unknown account or wrong password")
        request.session.clear()
        request.session["token"] = store.new_demo_session(actor_id, clock())
        request.session["csrf"] = secrets.token_urlsafe(32)
        return RedirectResponse("/", status_code=303)

    @app.post("/logout")
    async def logout(request: Request, row=Depends(current)):
        store.revoke_demo_session(request.session["token"], clock())
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    @app.get("/")
    async def home(row=Depends(current)):
        return RedirectResponse(HOMES[row["role"]], status_code=303)

    gateway = app.state.gateway

    def home_page(request, row, error=None, status_code=200):
        token = request.session["token"]
        context = {"actor": row, "error": error, "agent_mode": runner and runner.mode,
                   "episodes": runner.episodes(row["tenant"], row["case_id"]) if runner else [],
                   "timeline": store.timeline(row["tenant"], TIMELINE_KINDS[row["role"]])}
        if row["role"] == "customer":
            context.update(confirmations=gateway.pending_confirmations(token), inbox=store.inbox(row["id"]))
        elif row["role"] == "manager":
            context.update(approvals=gateway.pending_approvals(token), escalations=gateway.open_escalations(token))
        elif row["role"] == "support" and demo_resources:
            context.update(disclosure=request.session.get("disclosure", []))
        elif row["role"] == "policy_admin":
            context.update(review=review_context(token, context["timeline"], row["tenant"]))
        response = render(request, "home.html", **context)
        response.status_code = status_code
        return response

    for role_name, path in HOMES.items():
        def page(request: Request, row=Depends(role(role_name))):
            return home_page(request, row)
        app.get(path)(page)

    def review_context(token, timeline, tenant):
        listing = review.listing(token)
        draft, source, provenance = review_view.planted()
        planted_id = digest({"tenant": tenant, **lower(draft, source)})
        drafts, rules_by_bundle = [], {}
        for row in listing["drafts"]:
            draft = PolicyDraft.model_validate_json(row["draft_json"])
            source = SourceDocument.model_validate_json(row["source_json"])
            clauses = {clause.clause_id: clause for clause in draft.clauses}
            drafts.append({**row, "draft": draft, "clauses": clauses,
                           "witnesses": review_view.boundary_witnesses(draft, source),
                           "thresholds": review_view.thresholds(draft),
                           "check": row["check_json"] and json.loads(row["check_json"]),
                           "origin": "PLANTED FAULT (hand-written, not compiler output)" if row["id"] == planted_id
                                     else "policy draft",
                           "active": row["id"] == listing["active_draft"]})
            for bundle, draft_id in listing["bundles"].items():
                if draft_id == row["id"]:
                    rules_by_bundle[bundle] = {rule.rule_id: clauses[rule.clause_id] for rule in draft.rules}
        traces = []
        for event in timeline:
            for reason in event["data"].get("reasons", []):
                if reason.startswith("RULE:"):
                    clause = rules_by_bundle.get(event["data"].get("bundle_hash"), {}).get(reason[5:])
                    traces.append({"sequence": event["sequence"], "kind": event["data"]["kind"], "rule_id": reason[5:],
                                   "bundle_hash": event["data"]["bundle_hash"], "clause": clause})
        return {"active_hash": listing["active_hash"], "drafts": drafts, "traces": traces,
                "planted_provenance": provenance, "repair": review_view.held_repair_report()}

    def draft_row(token, draft_id):
        for row in review.listing(token)["drafts"]:
            if row["id"] == draft_id:
                return (PolicyDraft.model_validate_json(row["draft_json"]),
                        SourceDocument.model_validate_json(row["source_json"]))
        raise PermissionError("Unknown draft in administrator scope")

    def control(request, row, action, tasks=None, waiting=None, note=None):
        try:
            action(request.session["token"])
        except PermissionError as exc:
            return home_page(request, row, f"Refused: {exc}", 403)
        except ValueError as exc:
            return home_page(request, row, f"Not possible: {exc}", 409)
        if runner and waiting:
            for episode_id in runner.human_action(row["tenant"], row["case_id"], waiting, note):
                tasks.add_task(runner.run, episode_id)
        return RedirectResponse(HOMES[row["role"]], status_code=303)

    @app.post("/customer/confirm")
    async def confirm(request: Request, tasks: BackgroundTasks, row=Depends(role("customer"))):
        operation_id = str((await request.form()).get("operation_id", ""))
        return control(request, row, lambda token: gateway.confirm(token, operation_id), tasks,
                       "WAITING_CONFIRMATION", f"The customer confirmed operation {operation_id}.")

    @app.post("/customer/message")
    async def message(request: Request, tasks: BackgroundTasks, row=Depends(role("customer"))):
        text = str((await request.form()).get("text", "")).strip()[:2000]
        if runner is None:
            return home_page(request, row, "The support agent is not configured in this demo.", 409)
        if not text:
            return home_page(request, row, "Write a message first.", 400)
        episode_id = runner.customer_message(row["tenant"], row["case_id"], text)
        if episode_id:
            tasks.add_task(runner.run, episode_id)
        return RedirectResponse(HOMES["customer"], status_code=303)

    @app.post("/manager/decide")
    async def decide(request: Request, tasks: BackgroundTasks, row=Depends(role("manager"))):
        form = await request.form()
        request_id, decision = str(form.get("request_id", "")), str(form.get("decision", ""))
        if decision not in {"APPROVED", "DENIED"}:
            raise HTTPException(400, "Decision must be APPROVED or DENIED")
        return control(request, row, lambda token: gateway.approval_decision(token, request_id, decision), tasks,
                       "WAITING_APPROVAL", f"The manager recorded {decision} for approval request {request_id}.")

    @app.post("/manager/escalation")
    async def resolve(request: Request, tasks: BackgroundTasks, row=Depends(role("manager"))):
        form = await request.form()
        escalation_id, note = str(form.get("escalation_id", "")), str(form.get("note", "")).strip()
        return control(request, row, lambda token: gateway.resolve_escalation(token, escalation_id, note), tasks,
                       "WAITING_ESCALATION", f"A manager handled escalation {escalation_id}: {note[:500]} "
                                             "Nothing was granted: propose the call again if it is still needed.")

    @app.get("/results")
    async def results(request: Request, row=Depends(current)):
        data = json.loads(RESULTS.read_text(encoding="utf-8"))
        return render(request, "results.html", actor=row, results=data, report=tau2_report())

    @app.get("/experiments")
    async def experiments(request: Request, row=Depends(current)):
        data = tau2_report()
        episodes = sorted(path.stem for path in EPISODES.glob("*.json")) if EPISODES.is_dir() else []
        return render(request, "experiments.html", actor=row, report=data, episodes=episodes)

    @app.get("/experiments/episode/{name}")
    async def episode(name: str, request: Request, row=Depends(current)):
        path = EPISODES / f"{name}.json"
        if not EPISODE_NAME.match(name) or not path.is_file():
            raise HTTPException(404, "Unknown episode")
        return render(request, "episode.html", actor=row, episode=json.loads(path.read_text(encoding="utf-8")))

    @app.post("/support/disclosure")
    async def disclosure(request: Request, row=Depends(role("support"))):
        if not demo_resources:
            raise HTTPException(404, "Disclosure demonstration not configured")
        step = str((await request.form()).get("step", ""))
        proposals = {"restricted": consultant_message(demo_resources["restricted"], "disclosure-restricted"),
                     "public": consultant_message(demo_resources["public"], "disclosure-public")}
        log = request.session.get("disclosure", [])
        if step in proposals:
            proposal = proposals[step]
        elif step == "request_approval" and request.session.get("disclosure_operation"):
            proposal = {"tool": "request_approval", "operation_id": request.session["disclosure_operation"],
                        "reason_code": "CONFIDENTIAL_PARTNER_DELIVERY"}
        else:
            raise HTTPException(400, "Unknown step, or nothing to request approval for yet")
        try:
            result = dispatch("support", proposal, gateway=gateway, session_token=request.session["token"])
        except (PermissionError, ValueError) as exc:
            result = {"kind": "REFUSED", "error": str(exc)[:300]}
        if step == "restricted" and result.get("operation_id"):
            request.session["disclosure_operation"] = result["operation_id"]
        request.session["disclosure"] = (log + [{"step": step, "result": result}])[-8:]
        return RedirectResponse(HOMES["support"], status_code=303)

    @app.post("/admin/stage-planted")
    async def stage_planted(request: Request, row=Depends(role("policy_admin"))):
        draft, source, _ = review_view.planted()
        return control(request, row, lambda token: review.stage(token, draft, source))

    @app.post("/admin/import")
    async def import_draft(request: Request, row=Depends(role("policy_admin"))):
        form = await request.form()
        source_file, draft_file = form.get("source"), form.get("draft")
        if not isinstance(source_file, UploadFile) or not isinstance(draft_file, UploadFile):
            return home_page(request, row, "Upload a UTF-8 policy and a compiled draft JSON.", 409)
        source_bytes, draft_bytes = await source_file.read(400001), await draft_file.read(1000001)
        if len(source_bytes) > 400000 or len(draft_bytes) > 1000000:
            return home_page(request, row, "Policy or draft file is too large.", 409)

        def action(token):
            draft = PolicyDraft.model_validate_json(draft_bytes)
            compatible(draft)
            source = SourceDocument.from_bytes(draft.rules[0].source.document_id, source_bytes)
            review.stage(token, draft, source)

        return control(request, row, action)

    @app.post("/admin/edit")
    async def edit(request: Request, row=Depends(role("policy_admin"))):
        form = await request.form()

        def action(token):
            draft, source = draft_row(token, str(form.get("draft_id", "")))
            changes = {}
            for rule_id, index, *_ in review_view.thresholds(draft):
                try:
                    changes[(rule_id, index)] = (str(form.get(f"op:{rule_id}:{index}")),
                                                 int(str(form.get(f"lit:{rule_id}:{index}"))))
                except ValueError:
                    raise ValueError("Threshold values must be whole numbers") from None
            review.stage(token, review_view.edit_thresholds(draft, changes), source)
        return control(request, row, action)

    @app.post("/admin/check")
    async def check(request: Request, row=Depends(role("policy_admin"))):
        draft_id = str((await request.form()).get("draft_id", ""))

        def action(token):
            draft, source = draft_row(token, draft_id)
            review.check(token, draft_id, review_view.check_cases(draft, source))
        return control(request, row, action)

    @app.post("/admin/review")
    async def approve_draft(request: Request, row=Depends(role("policy_admin"))):
        form = await request.form()
        return control(request, row, lambda token: review.review(
            token, str(form.get("draft_id", "")), str(form.get("check_hash", "")), str(form.get("rationale", ""))))

    @app.post("/admin/activate")
    async def activate(request: Request, row=Depends(role("policy_admin"))):
        form = await request.form()
        return control(request, row, lambda token: review.activate(
            token, str(form.get("draft_id", "")), str(form.get("check_hash", "")), str(form.get("expected_active", ""))))

    @app.post("/admin/revoke")
    async def revoke(request: Request, row=Depends(role("policy_admin"))):
        draft_id = str((await request.form()).get("draft_id", ""))
        return control(request, row, lambda token: review.revoke(token, draft_id))

    @app.get("/admin/compiled")
    def compiled_list(request: Request, row=Depends(role("policy_admin"))):
        drafts = compiled_review.catalogue().values()
        groups = [(group, sorted((d for d in drafts if d["group"] == group), key=lambda d: d["name"]))
                  for group in compiled_review.GROUPS]
        return render(request, "compiled.html", actor=row, drafts=list(drafts),
                      groups=[(group, rows) for group, rows in groups if rows], analysis=None, error=None)

    def compiled_page(request, row, name, error=None, status_code=200):
        try:
            analysis = compiled_review.analyse(name)
        except LookupError:
            raise HTTPException(404, "Unknown draft") from None
        response = render(request, "compiled.html", actor=row, drafts=None, analysis=analysis, error=error,
                          facts=compiled_review.facts(analysis["domain"]), ops=compiled_review.OPS,
                          tools=compiled_review.tools(analysis["domain"]))
        response.status_code = status_code
        return response

    @app.get("/admin/compiled/{name}")
    def compiled_detail(name: str, request: Request, row=Depends(role("policy_admin"))):
        return compiled_page(request, row, name)

    @app.post("/admin/compiled/{name}")
    async def compiled_act(name: str, request: Request, row=Depends(role("policy_admin"))):
        form = await request.form()
        field = lambda key: str(form.get(key, ""))
        try:
            new = compiled_review.apply(name, field("action"), field("target"), field("rationale"), row["id"], clock,
                                        fact=field("fact"), op=field("op"), literal=field("literal"), kind=field("kind"),
                                        tools=[str(tool) for tool in form.getlist("tools")], req_fact=field("req_fact"),
                                        req_op=field("req_op"), req_literal=field("req_literal"))
        except LookupError:
            raise HTTPException(404, "Unknown draft") from None
        except ValueError as exc:
            return await run_in_threadpool(compiled_page, request, row, name, f"Not possible: {exc}", 409)
        return RedirectResponse(f"/admin/compiled/{new}", status_code=303)

    return app


def demo_app(database: Path, opa: Path, transport=None, policy_text="", agent_options=None):
    policy = OpaPolicy(opa, server=True)
    store = Store(database)
    store.seed_demo(policy.bundle_hash, time.time())
    resources = seed_disclosure_demo(store, time.time())
    passwords = {actor: secrets.token_urlsafe(9) for actor in LOGIN_ACTORS}
    return create_app(store, policy, time.time, transport, passwords, secrets.token_hex(32),
                      policy_text, agent_options, resources), passwords
