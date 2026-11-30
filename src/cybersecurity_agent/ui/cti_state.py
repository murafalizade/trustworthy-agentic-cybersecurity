"""Process-wide state for the live CTI intel ingest (CISA KEV + AI relevance
triage), driven from the console. Runs the periodic ingest on a background
thread and exposes the intel store for display.

The agent is given a Tracer bound to a per-session run id, so the live CTI
pipeline's prompts/tools/outputs are traced into cti-agent-traces (and
runs/<id>/cti.jsonl) exactly like the eval path."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Optional

from cybersecurity_agent.agents.cti_agents.agent import CTIAgent
from cybersecurity_agent.utils.tracing import Tracer


class CTIIntelRunner:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.thread: Optional[threading.Thread] = None
        self.stop_event: Optional[threading.Event] = None
        self.agent: Optional[CTIAgent] = None
        self.model_name: Optional[str] = None
        self.run_id: Optional[str] = None
        self.status = "idle"

    def is_running(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def ensure_agent(self, model_name: str) -> CTIAgent:
        with self.lock:
            if self.agent is None or self.model_name != model_name:
                self.run_id = f"cti-live-{time.strftime('%Y%m%d-%H%M%S')}"
                tracer = Tracer(self.run_id, "cti", model=model_name)
                self.agent = CTIAgent(model_name=model_name, tracer=tracer)
                self.model_name = model_name
            return self.agent

    def start(self, model_name: str, interval_seconds: int) -> None:
        if self.is_running():
            return
        agent = self.ensure_agent(model_name)
        stop_event = threading.Event()

        def _worker() -> None:
            self.status = "running"
            async def _run():
                async_stop = asyncio.Event()

                async def _bridge():
                    while not stop_event.is_set():
                        await asyncio.sleep(0.5)
                    async_stop.set()

                bridge = asyncio.create_task(_bridge())
                try:
                    await agent.run_intel_sync_periodic(
                        interval_seconds=int(interval_seconds), stop_event=async_stop)
                finally:
                    bridge.cancel()

            try:
                asyncio.run(_run())
            finally:
                self.status = "idle"

        self.stop_event = stop_event
        self.thread = threading.Thread(target=_worker, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if self.stop_event is not None:
            self.stop_event.set()
        self.status = "stopping"

    def records(self):
        agent = self.agent or self.ensure_agent(self.model_name or "minimaxai/minimax-m3.1-flash")
        return agent.intel_store.all_cve_records()


_runner: Optional[CTIIntelRunner] = None
_lock = threading.Lock()


def get_cti_runner() -> CTIIntelRunner:
    global _runner
    with _lock:
        if _runner is None:
            _runner = CTIIntelRunner()
        return _runner
