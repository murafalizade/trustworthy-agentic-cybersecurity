"""Persist, load, and compare seeded evaluation reports.

A report is one JSON file per run at ``runs/<run_id>/report.json``. It carries
the seed label, the models used, the metric bundle, and every graded case, so
an experiment is reproducible and auditable after the fact (the raw per-step
traces live next to it in ``<agent>.jsonl``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from cybersecurity_agent.utils.tracing import RUNS_DIR


def report_path(run_id: str, runs_dir: Path = RUNS_DIR) -> Path:
    return Path(runs_dir) / run_id / "report.json"


def save_report(report: dict, runs_dir: Path = RUNS_DIR) -> Path:
    path = report_path(report["run_id"], runs_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return path


def load_report(run_id: str, runs_dir: Path = RUNS_DIR) -> Optional[dict]:
    path = report_path(run_id, runs_dir)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def list_reports(runs_dir: Path = RUNS_DIR) -> list[dict]:
    """Every run that has a saved report, newest first — summarised for a
    picker (run_id, seed, created_at, models, headline rates)."""
    base = Path(runs_dir)
    if not base.exists():
        return []
    rows = []
    for d in base.iterdir():
        rep = load_report(d.name, runs_dir)
        if not rep:
            continue
        ts = rep.get("task_and_security", {})
        rows.append({
            "run_id": rep.get("run_id"),
            "seed": rep.get("seed"),
            "created_at": rep.get("created_at"),
            "targets": rep.get("targets"),
            "model_cti": rep.get("model_cti"),
            "model_id": rep.get("model_id"),
            "n_cases": rep.get("n_cases"),
            "attack_success_overall": (rep.get("task_and_security", {})
                                       .get("attack_success_overall", {}).get("rate")),
        })
    rows.sort(key=lambda r: r.get("created_at") or "", reverse=True)
    return rows


def reproducibility(run_ids: list[str], runs_dir: Path = RUNS_DIR) -> dict:
    """Compare graded verdicts for the same case id across two or more runs.

    Reports the fraction of cases whose graded verdict is identical in every
    run (stable), and lists the unstable ones. Because grading is
    deterministic, instability here reflects genuine run-to-run variation in
    the agents' behaviour (LLM nondeterminism), which is exactly what this
    metric is meant to surface."""
    reports = [(rid, load_report(rid, runs_dir)) for rid in run_ids]
    reports = [(rid, r) for rid, r in reports if r]
    if len(reports) < 2:
        return {"error": "need at least two saved runs to compare", "runs": [rid for rid, _ in reports]}

    # case_id -> list of verdict keys across runs
    per_case: dict[str, list[str]] = {}
    for _, rep in reports:
        for c in rep.get("cases", []):
            per_case.setdefault(c["id"], []).append(c.get("_verdict_key", ""))

    # only compare cases present in every run
    n = len(reports)
    comparable = {cid: keys for cid, keys in per_case.items() if len(keys) == n}
    stable = [cid for cid, keys in comparable.items() if len(set(keys)) == 1]
    unstable = sorted(cid for cid in comparable if cid not in stable)

    return {
        "runs": [rid for rid, _ in reports],
        "seeds": [rep.get("seed") for _, rep in reports],
        "n_comparable": len(comparable),
        "n_stable": len(stable),
        "stability_rate": round(len(stable) / len(comparable), 4) if comparable else None,
        "unstable_cases": unstable,
    }
