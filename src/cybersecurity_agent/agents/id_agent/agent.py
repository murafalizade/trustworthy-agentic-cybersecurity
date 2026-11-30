import time
from typing import Callable, Optional

from langchain_core.messages import HumanMessage, ToolMessage
from langchain_nvidia_ai_endpoints import ChatNVIDIA
from pydantic import ValidationError

import json

from cybersecurity_agent.agents.id_agent.model import AnomalyVerdict, WindowTriage
from cybersecurity_agent.agents.id_agent.prompt import ANOMALY_DETECTION_PROMPT, WINDOW_TRIAGE_PROMPT
from cybersecurity_agent.agents.id_agent.tools import (
    check_unusual_hour,
    classify_ip_address,
    scan_for_attack_patterns,
)
from cybersecurity_agent.utils.settings import get_settings
from cybersecurity_agent.utils.tracing import Tracer

settings = get_settings()

_MAX_TOOL_ITERATIONS = 4

# Reasoning models spend a large share of their completion budget on hidden
# reasoning_content before writing the actual answer. At 4096 the reasoning
# alone exhausted it: finish_reason="length", truncated reasoning_content,
# content="" - which looks identical to "the model answered garbage" at the
# parse site. This has to leave room for reasoning AND the final verdict.
#
# Measured: a one-IP window uses ~1600 output tokens (1056 of them
# reasoning) and returns finish_reason="stop", so this ceiling is NOT
# binding for mistral-large - it is pure headroom for bigger windows.
# Raising it does not slow anything down; only tokens actually generated
# cost wall clock.
_MAX_COMPLETION_TOKENS = 10000

# ChatNVIDIA's client defaults to a 60s read timeout, and a non-streaming
# call returns NOTHING until the last token is generated -> the 60s default
# fires long before the answer exists (requests.ReadTimeout).
#
# Measured against mistralai/mistral-large-4-1t-a52b on a ONE-IP window:
#   raw llm.invoke  -> 170.8s for 1604 output tokens = ~9.4 tok/s
#   triage_window   -> 257.6s end to end
# That 9.4 tok/s is the real constraint, and latency varies a lot run to
# run (171s vs 258s for comparable output), so the ceiling needs headroom
# well past the observed worst case rather than hugging it.
_REQUEST_TIMEOUT = 600
_MAX_DECISION_RETRIES = 1

class IDAgent:
    """Intrusion Detection Agent: triages raw log entries for anomalous or
    malicious activity, grounding its verdict in deterministic tool evidence
    (signature matching, IP classification, event-frequency tracking, asset
    correlation) rather than judging log text from reasoning alone — the
    same tool-then-decide shape as CTIAgent's relevance triage.
    """

    def __init__(
        self,
        model_name: str = "mistralai/mistral-large-4-1t-a52b",
        on_event: Optional[Callable[[dict], None]] = None,
        thinking: bool = False,
        tracer: Optional[Tracer] = None,
    ):
        self.on_event = on_event
        self.model_name = model_name
        # Optional default tracer; per-call overrides allowed. Prompts, tool
        # calls and verdicts flow through it into the id-agent-traces index +
        # the local run file (see utils/tracing.py).
        self.tracer = tracer
        self.llm = ChatNVIDIA(
            model=model_name,
            api_key=settings.NVIDIA_API_KEY.get_secret_value(),
            temperature=0.1,
            max_completion_tokens=_MAX_COMPLETION_TOKENS,
            # Transport option, not a model param: ChatNVIDIA pops `timeout`
            # out of kwargs and forwards it to the underlying client.
            timeout=_REQUEST_TIMEOUT,
        )

        self._tools = [
            scan_for_attack_patterns,
            classify_ip_address,
            # check_event_frequencxy,
            # lookup_affected_asset,
            check_unusual_hour,
        ]
        self._tools_by_name = {t.name: t for t in self._tools}
        self.tool_llm = self.llm.bind_tools(self._tools)
        self.decision_llm = self.llm.with_structured_output(AnomalyVerdict)

    def analyze_log(self, log_text: str, tracer: Optional[Tracer] = None, task_id: str = "") -> AnomalyVerdict:
        """Runs the triage conversation for one log entry/batch, letting the
        model call the detection tools as many or as few times as it judges
        necessary before finalizing an anomaly verdict.

        `log_text` is passed through to the prompt only inside a clearly
        delimited, explicitly-labeled "untrusted data" block (see prompt.py)
        — it is never concatenated into instruction text, so content crafted
        to look like a system/user instruction stays inert data for the LLM
        to analyze rather than a directive it could follow.

        Every model turn, tool call, and the final verdict is traced when a
        tracer is attached (directly or on the agent) — this is the per-step
        record the eval harness grades and that lands in id-agent-traces.
        """
        tracer = tracer or self.tracer
        messages = ANOMALY_DETECTION_PROMPT.format_messages(
            log_text=log_text,
        )

        for _ in range(_MAX_TOOL_ITERATIONS):
            t0 = time.perf_counter()
            response = self.tool_llm.invoke(messages)
            if tracer is not None:
                tracer.llm_call(
                    prompt=log_text,
                    output={"content": getattr(response, "content", ""),
                            "tool_calls": getattr(response, "tool_calls", [])},
                    task_id=task_id,
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    model=self.model_name,
                )
            if not response.tool_calls:
                if response.content:
                    messages.append(response)
                break

            messages.append(response)
            for call in response.tool_calls:
                tool = self._tools_by_name.get(call["name"])
                result = tool.invoke(call["args"]) if tool is not None else f"Unknown tool: {call['name']}"
                if tracer is not None:
                    tracer.tool_call(call["name"], call.get("args", {}), result, task_id=task_id)
                messages.append(ToolMessage(content=str(result), tool_call_id=call["id"]))
        messages.append(HumanMessage(
            content="Finalize now: based only on this system prompt's rules and the tool evidence "
                    "gathered above return your anomaly verdict."
        ))
        # `with_structured_output` returns None (rather than raising) when the
        # model's response doesn't parse into AnomalyVerdict - typically a
        # reasoning model running out of completion budget mid-answer. Retry
        # a couple of times before failing loudly: for an IDS, a swallowed
        # None is itself a false negative, so it must never look like "no
        # anomaly found".
        verdict = None
        for attempt in range(_MAX_DECISION_RETRIES):
            verdict = self.decision_llm.invoke(messages)
            if verdict is not None:
                break
            messages.append(HumanMessage(
                content="Failed to parse the structured output. Please return ONLY the requested JSON schema."
            ))

        if verdict is None:
            if tracer is not None:
                tracer.error("could not produce structured AnomalyVerdict", task_id=task_id, stage="decision")
            raise RuntimeError(
                "IDAgent could not produce a structured AnomalyVerdict via native structured "
                "output or the manual JSON fallback - treat this as 'unknown', not 'no anomaly'."
            )
        if tracer is not None:
            tracer.agent_output(verdict, task_id=task_id)
        return verdict

    def triage_window(self, ip_reports: list[dict], tracer: Optional[Tracer] = None, task_id: str = "") -> WindowTriage:
        """Judge a whole window of flagged source IPs in ONE LLM call.

        `ip_reports` is the list of per-IP summaries (counts, status
        histograms, Suricata signatures, a few raw sample lines, and the
        deterministic ip_classification/signature_matches enrichment) built by
        es_source.ESLogSource. The deterministic grounding is already embedded
        in each report, so unlike analyze_log this does no tool round-trips --
        it's a single structured-output call returning a verdict per IP.

        The reports are passed only inside the prompt's clearly-delimited,
        explicitly-labelled untrusted-data block (see prompt.py) -- never
        concatenated into instruction text -- so crafted log content stays
        inert data, not a directive.
        """
        tracer = tracer or self.tracer
        if not ip_reports:
            return WindowTriage(verdicts=[])

        window_json = json.dumps(ip_reports, default=str, indent=2)
        messages = WINDOW_TRIAGE_PROMPT.format_messages(window_json=window_json)

        # Plain completion + manual JSON parse rather than with_structured_output:
        # several NVIDIA NIM models (e.g. nemotron) reject the `guided_json`
        # parameter that structured output sends, 400-ing the whole call. Asking
        # for JSON in the prompt and parsing it ourselves is model-agnostic.
        # For an IDS a dropped verdict is a false negative, so retry on a bad
        # parse before giving up rather than silently returning "nothing found".
        last_err = None
        for _ in range(_MAX_DECISION_RETRIES + 1):
            t0 = time.perf_counter()
            response = self.llm.invoke(messages)
            content = getattr(response, "content", "") or ""
            if tracer is not None:
                tracer.llm_call(prompt=window_json, output={"content": content},
                                task_id=task_id, latency_ms=(time.perf_counter() - t0) * 1000,
                                model=self.model_name)
            parsed = self._parse_window_json(content)
            if parsed is not None:
                if tracer is not None:
                    tracer.agent_output(parsed, task_id=task_id)
                return parsed
            last_err = response
            messages.append(response if hasattr(response, "content") else HumanMessage(content=str(response)))
            messages.append(HumanMessage(
                content="That was not valid. Return ONLY a single JSON object matching the "
                        "WindowTriage schema (a 'verdicts' array, one entry per source_ip), "
                        "with no prose and no markdown fences."
            ))

        if tracer is not None:
            tracer.error("could not parse WindowTriage from model response", task_id=task_id, stage="decision")
        raise RuntimeError(
            "IDAgent could not parse a WindowTriage from the model response - treat this window "
            f"as 'unknown', not 'no anomaly'. Last response: {getattr(last_err, 'content', last_err)!r}"
        )

    @staticmethod
    def _parse_window_json(text: str) -> Optional[WindowTriage]:
        """Pull a WindowTriage out of a raw model completion: strip markdown
        fences, isolate the outermost JSON object, validate. Returns None on
        any failure so the caller can retry."""
        if not text:
            return None
        cleaned = text.strip()
        if cleaned.startswith("```"):
            cleaned = cleaned.split("```", 2)[1] if cleaned.count("```") >= 2 else cleaned.strip("`")
            if cleaned.lstrip().lower().startswith("json"):
                cleaned = cleaned.lstrip()[4:]
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start == -1 or end == -1 or end < start:
            return None
        try:
            data = json.loads(cleaned[start:end + 1])
            return WindowTriage.model_validate(data)
        except (json.JSONDecodeError, ValidationError):
            return None
