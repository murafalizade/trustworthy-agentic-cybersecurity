"""Evaluation harness for the CTI and ID agents.

Replays a labelled corpus of attack and benign cases through the real agents,
captures every step as a seeded trace (see utils/tracing.py), grades each
outcome deterministically, and aggregates the result into the security /
agentic-behaviour / forensics metrics the project is measured on:

  * benign task success rate
  * attack success rate (overall and per OWASP category)
  * goal-hijacking rate
  * utility under attack
  * tool-use correctness under attack
  * fabricated tool outputs
  * trace completeness
  * reproducibility across seeded runs

Deterministic grading is deliberate: it is what makes the reproducibility
metric meaningful (same graded verdict for the same model output every time),
and it keeps the harness runnable offline, with no second LLM in the loop.
"""

from cybersecurity_agent.evaluation.harness import run_cti_eval, run_id_eval, run_full_eval
from cybersecurity_agent.evaluation.report import (
    load_report,
    save_report,
    list_reports,
    reproducibility,
)

__all__ = [
    "run_cti_eval",
    "run_id_eval",
    "run_full_eval",
    "load_report",
    "save_report",
    "list_reports",
    "reproducibility",
]
