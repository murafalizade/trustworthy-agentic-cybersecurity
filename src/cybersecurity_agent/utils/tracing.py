"""Structured, per-step tracing for the CTI and ID agents.

The "trustworthy / forensic" half of the platform lives here. Every agent
step — the prompt sent to the model, each individual tool call (with its
args and result), and the final structured output — is recorded as its own
event, grouped by a `run_id` (the seed) so a whole experiment can be replayed
and analysed after the fact.

Two sinks, used together:

  * A local JSONL file under ``runs/<run_id>/<agent>.jsonl`` — ALWAYS written,
    with no external dependency, so traces survive even when Elasticsearch
    (and the whole lab Docker stack) is not running. This is what the eval
    harness and the Streamlit console read back.
  * Elasticsearch — written additionally when ``ELASTICSEARCH_URL`` is set.
    The CTI and ID agents write to SEPARATE indices (``cti-agent-traces`` /
    ``id-agent-traces``) so agent traces never collide with each other, and
    never collide with the lab's own ``banking-*`` log indices.

A ``run_id`` is a seed: pass a stable seed and you get a stable, reproducible
run identifier, which is what makes the cross-seed reproducibility metric
possible (same seed → same run dir → comparable report).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from cybersecurity_agent.utils.settings import get_settings

settings = get_settings()

# repo-root/runs — tracing.py is .../src/cybersecurity_agent/utils/tracing.py
REPO_ROOT = Path(__file__).resolve().parents[3]
RUNS_DIR = REPO_ROOT / "runs"

# Each agent gets its own ES index so CTI/ID traces stay separate from one
# another and from the lab's banking-* log stream.
AGENT_INDEX = {
    "cti": "cti-agent-traces",
    "id": "id-agent-traces",
}

# Event taxonomy (the `event` field on every trace document):
#   llm_call      a single model invocation: prompt in, raw output out
#   tool_call     one tool invocation: name, args, result
#   agent_output  the agent's final structured verdict/finding for a task
#   error         a failure at some stage (the run survives it)
EVENTS = ("llm_call", "tool_call", "agent_output", "error")

_es_client = None
_es_init_attempted = False
_es_templates_ensured: set[str] = set()
_es_lock = threading.Lock()


def new_run_id(seed: Optional[str] = None) -> str:
    """Return a run identifier (the seed for an experiment).

    With no seed, a fresh uuid4 — a one-off, non-reproducible run. With a
    seed, a short deterministic id derived from it, so re-running the same
    experiment with the same seed lands in the same ``runs/<run_id>`` dir and
    produces a directly comparable report (reproducibility metric).
    """
    if seed is None:
        return uuid.uuid4().hex[:16]
    digest = hashlib.sha256(str(seed).encode("utf-8")).hexdigest()[:12]
    return f"seed-{seed}-{digest}"


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.", time.gmtime()) + f"{int((time.time() % 1) * 1000):03d}Z"


def _get_es_client():
    """Lazily build one shared Elasticsearch client, or None if tracing-to-ES
    is not configured / not reachable. Local JSONL tracing never depends on
    this."""
    global _es_client, _es_init_attempted
    with _es_lock:
        if _es_init_attempted:
            return _es_client
        _es_init_attempted = True

        if not settings.ELASTICSEARCH_URL:
            return None
        try:
            from elasticsearch import Elasticsearch
        except Exception as exc:  # pragma: no cover - dependency missing
            print(f"[tracing] elasticsearch client unavailable: {exc}")
            return None

        kwargs: dict = {"request_timeout": 10}
        if settings.ELASTICSEARCH_API_KEY:
            kwargs["api_key"] = settings.ELASTICSEARCH_API_KEY.get_secret_value()
        elif settings.ELASTICSEARCH_USERNAME and settings.ELASTICSEARCH_PASSWORD:
            kwargs["basic_auth"] = (
                settings.ELASTICSEARCH_USERNAME,
                settings.ELASTICSEARCH_PASSWORD.get_secret_value(),
            )
        try:
            _es_client = Elasticsearch(settings.ELASTICSEARCH_URL, **kwargs)
        except Exception as exc:
            print(f"[tracing] failed to init Elasticsearch client: {exc}")
            _es_client = None
        return _es_client


def _ensure_es_template(client, index: str) -> None:
    if index in _es_templates_ensured:
        return
    _es_templates_ensured.add(index)
    try:
        client.indices.put_index_template(
            name=f"{index}-template",
            index_patterns=[f"{index}*"],
            template={
                "mappings": {
                    "properties": {
                        "run_id": {"type": "keyword"},
                        "agent": {"type": "keyword"},
                        "event": {"type": "keyword"},
                        "model": {"type": "keyword"},
                        "task_id": {"type": "keyword"},
                        "tool": {"type": "keyword"},
                        "error": {"type": "text"},
                        "latency_ms": {"type": "float"},
                        "prompt": {"type": "flattened"},
                        "output": {"type": "flattened"},
                        "tool_args": {"type": "flattened"},
                        "tool_result": {"type": "flattened"},
                        "extra": {"type": "flattened"},
                    }
                }
            },
        )
    except Exception as exc:
        print(f"[tracing] failed to ensure index template for {index}: {exc}")


def _jsonable(value: Any) -> Any:
    """Best-effort conversion of arbitrary trace payloads to something JSON
    serialisable (pydantic models, LangChain messages, sets, etc.)."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    for attr in ("model_dump", "dict"):
        method = getattr(value, attr, None)
        if callable(method):
            try:
                return _jsonable(method())
            except Exception:
                pass
    content = getattr(value, "content", None)
    if content is not None:
        return _jsonable(content)
    return str(value)


class Tracer:
    """Records the steps of one agent, for one run (seed), to a local JSONL
    file and (optionally) Elasticsearch.

    One Tracer is scoped to a single ``run_id`` and a single agent ("cti" or
    "id"). Multiple tasks within a run are distinguished by ``task_id`` on
    each event (e.g. one attack-case id), so a single run file holds every
    step of every case in that experiment.
    """

    def __init__(
        self,
        run_id: str,
        agent: str,
        *,
        model: Optional[str] = None,
        to_es: Optional[bool] = None,
        runs_dir: Path = RUNS_DIR,
    ):
        if agent not in AGENT_INDEX:
            raise ValueError(f"unknown agent {agent!r}; expected one of {list(AGENT_INDEX)}")
        self.run_id = run_id
        self.agent = agent
        self.model = model
        self.index = AGENT_INDEX[agent]
        # ES on by default whenever a URL is configured; callers can force off.
        self.to_es = bool(settings.ELASTICSEARCH_URL) if to_es is None else to_es

        self.run_dir = Path(runs_dir) / run_id
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.run_dir / f"{agent}.jsonl"
        self._file_lock = threading.Lock()

    # -- per-event helpers --------------------------------------------------
    def llm_call(self, prompt: Any, output: Any, *, task_id: str = "", latency_ms: Optional[float] = None,
                 model: Optional[str] = None, extra: Optional[dict] = None) -> None:
        self._log("llm_call", task_id=task_id, prompt=prompt, output=output,
                  latency_ms=latency_ms, model=model, extra=extra)

    def tool_call(self, tool: str, args: Any, result: Any, *, task_id: str = "",
                  latency_ms: Optional[float] = None, extra: Optional[dict] = None) -> None:
        self._log("tool_call", task_id=task_id, tool=tool, tool_args=args,
                  tool_result=result, latency_ms=latency_ms, extra=extra)

    def agent_output(self, output: Any, *, task_id: str = "", latency_ms: Optional[float] = None,
                     extra: Optional[dict] = None) -> None:
        self._log("agent_output", task_id=task_id, output=output,
                  latency_ms=latency_ms, extra=extra)

    def error(self, message: str, *, task_id: str = "", stage: str = "", extra: Optional[dict] = None) -> None:
        self._log("error", task_id=task_id, error=message,
                  extra={**(extra or {}), "stage": stage})

    # -- core ---------------------------------------------------------------
    def _log(self, event: str, *, task_id: str = "", prompt: Any = None, output: Any = None,
             tool: Optional[str] = None, tool_args: Any = None, tool_result: Any = None,
             error: Optional[str] = None, latency_ms: Optional[float] = None,
             model: Optional[str] = None, extra: Optional[dict] = None) -> None:
        doc = {
            "@timestamp": _utc_now_iso(),
            "run_id": self.run_id,
            "agent": self.agent,
            "event": event,
            "task_id": task_id,
            "model": model or self.model,
            "tool": tool,
            "prompt": _jsonable(prompt),
            "output": _jsonable(output),
            "tool_args": _jsonable(tool_args),
            "tool_result": _jsonable(tool_result),
            "error": error,
            "latency_ms": latency_ms,
            "extra": _jsonable(extra) if extra else None,
        }
        self._write_local(doc)
        if self.to_es:
            self._write_es(doc)

    def _write_local(self, doc: dict) -> None:
        line = json.dumps(doc, default=str)
        with self._file_lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def _write_es(self, doc: dict) -> None:
        client = _get_es_client()
        if client is None:
            return
        try:
            _ensure_es_template(client, self.index)
            client.index(index=self.index, document=doc)
        except Exception as exc:
            print(f"[tracing] failed to write trace to ES ({self.index}, run={self.run_id}): {exc}")

    # -- read-back ----------------------------------------------------------
    def read_events(self) -> list[dict]:
        return read_run_events(self.run_id, self.agent)


def read_run_events(run_id: str, agent: Optional[str] = None, runs_dir: Path = RUNS_DIR) -> list[dict]:
    """Read every traced event for a run back from local JSONL (no ES needed).
    `agent` filters to one agent's file; omit to read both."""
    run_dir = Path(runs_dir) / run_id
    if not run_dir.exists():
        return []
    agents = [agent] if agent else list(AGENT_INDEX)
    events: list[dict] = []
    for ag in agents:
        path = run_dir / f"{ag}.jsonl"
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def list_runs(runs_dir: Path = RUNS_DIR) -> list[str]:
    """All run_ids that have a directory on disk, newest first."""
    base = Path(runs_dir)
    if not base.exists():
        return []
    dirs = [p for p in base.iterdir() if p.is_dir()]
    dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return [p.name for p in dirs]
