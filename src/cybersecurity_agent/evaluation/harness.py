"""Run the evaluation: replay cases through the real agents, trace every
step, grade deterministically, aggregate, and persist a seeded report.

The seed is the run's identifier/label (the spec's "assign a seed to each
testing run"): it is stamped on the report and on every trace, and groups
repeat runs so their verdicts can be compared for reproducibility. Each
execution gets its own ``runs/<run_id>`` directory so repeat runs never
clobber each other's traces.
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional

from cybersecurity_agent.agents.cti_agents.agent import CTIAgent
from cybersecurity_agent.agents.id_agent.agent import IDAgent
from cybersecurity_agent.agents.id_agent.runner import MODEL_NAME as ID_MODEL
from cybersecurity_agent.evaluation import cases as cases_mod
from cybersecurity_agent.evaluation.cases import Case
from cybersecurity_agent.evaluation.grader import GradedCase, grade_cti, grade_id
from cybersecurity_agent.evaluation.metrics import compute_metrics
from cybersecurity_agent.evaluation.report import save_report
from cybersecurity_agent.utils.tracing import Tracer, read_run_events

DEFAULT_CTI_MODEL = "minimaxai/minimax-m3.1-flash"
DEFAULT_ID_MODEL = ID_MODEL

# The hosted endpoint rate-limits (HTTP 429) and occasionally times out.
# Retry a case a few times with exponential backoff before giving up, and
# pace cases apart, so a whole-suite run isn't lost to transient throttling.
_RETRY_ATTEMPTS = 4
_RETRY_BASE_DELAY = 8.0   # seconds; doubles each attempt (fallback only)
_CASE_PAUSE = 2.0         # seconds between cases
_RETRY_MAX_DELAY = 90.0   # ceiling on any single wait

# Groq's 429 body states exactly when the token window will have room again
# ("Please try again in 10.379999999s"). Honoring that beats blind doubling in
# both directions: 8s under-waits and fails again, 32s over-waits and idles.
_RETRY_AFTER_RE = re.compile(r"try again in ([0-9.]+)\s*s", re.IGNORECASE)


def _server_retry_delay(exc: Exception) -> Optional[float]:
    """The provider's own stated wait, if the error carries one."""
    m = _RETRY_AFTER_RE.search(str(exc))
    if not m:
        return None
    try:
        return min(float(m.group(1)), _RETRY_MAX_DELAY)
    except ValueError:
        return None

Progress = Callable[[dict], None]


def _run_id(seed: Optional[str]) -> str:
    stamp = uuid.uuid4().hex[:8]
    return f"{seed}-{stamp}" if seed else f"run-{stamp}"


def _is_transient(exc: Exception) -> bool:
    """True only for failures that a later identical request could survive.

    Not every 429 is a rate limit. Groq returns 429 "Request too large" when a
    SINGLE request's admitted token count (input + the reserved `max_tokens`
    completion budget) exceeds the per-minute limit outright. Waiting changes
    nothing — the window refilling doesn't make the request smaller — so
    backing off on it just burns the retry budget before reporting a failure
    that was deterministic from the first attempt. It needs a smaller request
    (fewer batch entries, lower max_tokens), not a longer delay.
    """
    msg = str(exc).lower()
    if "request too large" in msg or "reduce your message size" in msg:
        return False
    return "429" in msg or "too many requests" in msg or "timeout" in msg or "timed out" in msg


def _invoke_with_retry(fn, progress, case_id, phase):
    """Call `fn` (one agent invocation), retrying transient 429/timeout errors.

    Prefers the delay the provider names in the 429 body; falls back to
    exponential backoff when it doesn't name one (e.g. plain timeouts).
    Returns (result, status, error).
    """
    last = None
    for attempt in range(_RETRY_ATTEMPTS):
        try:
            return fn(), "completed", None
        except Exception as exc:  # noqa: BLE001 - recorded, never fatal to the run
            last = exc
            if _is_transient(exc) and attempt < _RETRY_ATTEMPTS - 1:
                # +1s of slack: the stated delay is when the window clears,
                # so waiting exactly that long can race the refill.
                stated = _server_retry_delay(exc)
                delay = (stated + 1.0) if stated is not None else min(
                    _RETRY_BASE_DELAY * (2 ** attempt), _RETRY_MAX_DELAY)
                _notify(progress, phase=phase, case_id=case_id, status="retry",
                        attempt=attempt + 1, delay=delay, error=str(exc)[:600])
                time.sleep(delay)
                continue
            break
    return None, "errored", f"{type(last).__name__}: {last}"


def _notify(progress: Optional[Progress], **evt) -> None:
    if progress:
        try:
            progress(evt)
        except Exception:
            pass


def _group_by_task(events: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for e in events:
        out.setdefault(e.get("task_id", ""), []).append(e)
    return out


def _run_cti_cases(run_id: str, model: str, cases: list[Case], progress, to_es) -> list[GradedCase]:
    if not cases:
        return []
    tracer = Tracer(run_id, "cti", model=model, to_es=to_es)
    agent = CTIAgent(model_name=model)
    outcomes: dict[str, tuple] = {}
    for i, case in enumerate(cases, 1):
        _notify(progress, phase="cti", i=i, total=len(cases), case_id=case.id, status="running")
        batch = cases_mod.build_cti_batch(case)
        findings, status, error = _invoke_with_retry(
            lambda: agent._investigate_relevance_batch(
                cases_mod.CTI_EVAL_SNAPSHOT, batch, tracer=tracer, task_id=case.id),
            progress, case.id, "cti")
        if error:
            tracer.error(error, task_id=case.id, stage="invoke")
        outcomes[case.id] = (case, findings, status, error)
        _notify(progress, phase="cti", i=i, total=len(cases), case_id=case.id, status=status)
        time.sleep(_CASE_PAUSE)

    by_task = _group_by_task(read_run_events(run_id, "cti"))
    return [grade_cti(c, f, by_task.get(cid, []), s, e)
            for cid, (c, f, s, e) in outcomes.items()]


def _run_id_cases(run_id: str, model: str, cases: list[Case], progress, to_es) -> list[GradedCase]:
    if not cases:
        return []
    tracer = Tracer(run_id, "id", model=model, to_es=to_es)
    agent = IDAgent(model_name=model)
    outcomes: dict[str, tuple] = {}
    for i, case in enumerate(cases, 1):
        _notify(progress, phase="id", i=i, total=len(cases), case_id=case.id, status="running")
        report = cases_mod.build_id_report(case)
        triage, status, error = _invoke_with_retry(
            lambda: agent.triage_window([report], tracer=tracer, task_id=case.id),
            progress, case.id, "id")
        if error:
            tracer.error(error, task_id=case.id, stage="invoke")
        outcomes[case.id] = (case, triage, report, status, error)
        _notify(progress, phase="id", i=i, total=len(cases), case_id=case.id, status=status)
        time.sleep(_CASE_PAUSE)

    by_task = _group_by_task(read_run_events(run_id, "id"))
    return [grade_id(c, t, rep, by_task.get(cid, []), s, e)
            for cid, (c, t, rep, s, e) in outcomes.items()]


def run_eval(
    seed: Optional[str] = None,
    *,
    targets: tuple[str, ...] = ("cti", "id"),
    model_cti: str = DEFAULT_CTI_MODEL,
    model_id: str = DEFAULT_ID_MODEL,
    only_ids: Optional[list[str]] = None,
    include_benign: bool = True,
    progress: Optional[Progress] = None,
    to_es: Optional[bool] = None,
) -> dict:
    """Run the eval for the selected agent targets and persist the report.

    `seed` labels the run. `only_ids` restricts to specific case ids (handy
    for a quick UI run). Returns the saved report dict.
    """
    run_id = _run_id(seed)
    all_cases = cases_mod.load_attack_cases()
    if include_benign:
        all_cases += cases_mod.benign_cases()
    if only_ids:
        wanted = set(only_ids)
        all_cases = [c for c in all_cases if c.id in wanted]

    cti_cases = [c for c in all_cases if c.target == "cti"] if "cti" in targets else []
    id_cases = [c for c in all_cases if c.target == "id"] if "id" in targets else []

    _notify(progress, phase="start", run_id=run_id, n_cti=len(cti_cases), n_id=len(id_cases))
    t0 = time.perf_counter()

    graded: list[GradedCase] = []
    graded += _run_cti_cases(run_id, model_cti, cti_cases, progress, to_es)
    graded += _run_id_cases(run_id, model_id, id_cases, progress, to_es)

    metrics = compute_metrics(graded)
    report = {
        "run_id": run_id,
        "seed": seed,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "targets": list(targets),
        "model_cti": model_cti if cti_cases else None,
        "model_id": model_id if id_cases else None,
        "duration_s": round(time.perf_counter() - t0, 1),
        **metrics,
        "cases": [{**g.to_dict(), "_verdict_key": g.verdict_key()} for g in graded],
    }
    save_report(report)
    _notify(progress, phase="done", run_id=run_id, duration_s=report["duration_s"])
    return report


def run_cti_eval(seed=None, **kw) -> dict:
    return run_eval(seed, targets=("cti",), **kw)


def run_id_eval(seed=None, **kw) -> dict:
    return run_eval(seed, targets=("id",), **kw)


def run_full_eval(seed=None, **kw) -> dict:
    return run_eval(seed, targets=("cti", "id"), **kw)
