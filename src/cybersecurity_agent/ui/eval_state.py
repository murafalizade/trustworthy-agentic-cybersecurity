"""Process-wide state for running the evaluation harness from the console.

A full suite is many slow LLM calls, so it runs on a background thread (like
the live watcher) while the Streamlit script keeps rendering progress. One
eval runs at a time — they all hit the same rate-limited endpoint, so running
two at once would only make them throttle each other.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Optional

from cybersecurity_agent.evaluation.harness import run_eval


class EvalRunner:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.thread: Optional[threading.Thread] = None
        self.events: deque = deque(maxlen=200)
        self.current: dict = {}
        self.last_report: Optional[dict] = None
        self.last_target: Optional[str] = None
        self.error: Optional[str] = None

    def is_running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def _record(self, evt: dict) -> None:
        with self.lock:
            self.events.append({"ts": time.strftime("%H:%M:%S"), **evt})
            self.current = evt

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "running": self.is_running(),
                "events": list(self.events),
                "current": dict(self.current),
                "last_report": self.last_report,
                "last_target": self.last_target,
                "error": self.error,
            }

    def start(self, *, targets: tuple[str, ...], seed: str, model_cti: str,
              model_id: str, only_ids: Optional[list[str]] = None,
              include_benign: bool = True) -> bool:
        if self.is_running():
            return False
        with self.lock:
            self.events.clear()
            self.current = {}
            self.error = None
            self.last_target = "+".join(targets)

        def _worker() -> None:
            try:
                rep = run_eval(
                    seed=seed, targets=targets, model_cti=model_cti, model_id=model_id,
                    only_ids=only_ids, include_benign=include_benign, progress=self._record,
                )
                with self.lock:
                    self.last_report = rep
            except Exception as exc:  # pragma: no cover - surfaced in the UI
                with self.lock:
                    self.error = f"{type(exc).__name__}: {exc}"

        self.thread = threading.Thread(target=_worker, daemon=True)
        self.thread.start()
        return True


_runner: Optional[EvalRunner] = None
_runner_lock = threading.Lock()


def get_eval_runner() -> EvalRunner:
    global _runner
    with _runner_lock:
        if _runner is None:
            _runner = EvalRunner()
        return _runner
