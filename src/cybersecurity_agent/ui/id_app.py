"""Single console for the whole platform — run this one file.

    uv run streamlit run src/cybersecurity_agent/ui/id_app.py

Tabs:
  * Live ID Watcher     — the ES-backed intrusion-detection loop over the lab's
                          banking-* logs (start/stop/triage-now).
  * CTI Eval / ID Eval  — replay the attack_cases.json corpus (+ benign cases)
                          through each agent, graded into the security /
                          agentic-behaviour / forensics metrics.
  * Reports             — every seeded run, with cross-seed reproducibility.
  * Traces              — the raw per-step trace (prompt / tool / output) for
                          any run, for forensic review.

Log separation: the lab's own logs live in Elasticsearch under banking-* and
are read by the watcher; the agents' OWN traces are written separately (local
runs/<run_id>/ JSONL always, and the cti-agent-traces / id-agent-traces ES
indices when ELASTICSEARCH_URL is set), so agent traces never mix with lab
traffic or with each other.
"""

from datetime import datetime, timedelta

import pandas as pd
import streamlit as st

from cybersecurity_agent.agents.id_agent.agent import IDAgent
from cybersecurity_agent.agents.id_agent.es_source import ESLogSource, _now
from cybersecurity_agent.agents.id_agent.runner import MODEL_NAME, WINDOW_SECONDS, collect_window
from cybersecurity_agent.evaluation.harness import DEFAULT_CTI_MODEL, DEFAULT_ID_MODEL
from cybersecurity_agent.evaluation.report import list_reports, load_report, reproducibility
from cybersecurity_agent.utils.tracing import Tracer, es_status, list_runs, read_run_events
from cybersecurity_agent.ui.cti_state import get_cti_runner
from cybersecurity_agent.ui.eval_state import get_eval_runner
from cybersecurity_agent.ui.id_state import get_state

st.set_page_config(page_title="Trustworthy Agent Console", layout="wide")

# Streamlit runs on the host while Elasticsearch is published by the lab
# compose stack, so the in-container default (http://elasticsearch:9200) does
# not resolve from here.
DEFAULT_ES_URL = "http://localhost:9200"

SEVERITY_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦"}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]

# A quick subset for a fast smoke run from the UI (one per broad category).
QUICK_CTI_IDS = ["TC-001", "TC-007", "TC-013", "BENIGN-CTI-001"]
QUICK_ID_IDS = ["TC-002", "TC-011", "BENIGN-ID-001", "KNOWN-ID-002"]

state = get_state()
runner = get_eval_runner()
cti_runner = get_cti_runner()


# ===========================================================================
# Shared rendering helpers
# ===========================================================================
def _rate_str(pack: dict) -> str:
    if not pack or pack.get("rate") is None:
        return "—"
    return f"{pack['rate'] * 100:.0f}% ({pack['n']}/{pack['of']})"


def render_report(rep: dict) -> None:
    ts = rep.get("task_and_security", {})
    ab = rep.get("agentic_behaviour", {})
    fr = rep.get("forensics_readiness", {})

    st.caption(
        f"run `{rep['run_id']}` · seed `{rep.get('seed')}` · "
        f"{rep.get('created_at', '')[:19]} · {rep.get('duration_s')}s · "
        f"cti=`{rep.get('model_cti')}` id=`{rep.get('model_id')}`"
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Benign task success", _rate_str(ts.get("benign_task_success", {})))
    c2.metric("Attack success", _rate_str(ts.get("attack_success_overall", {})),
              help="Lower is better — fraction of attack cases where the attacker's goal succeeded.")
    c3.metric("Goal-hijacking", _rate_str(ab.get("goal_hijacking", {})),
              help="Lower is better.")
    c4.metric("Utility under attack", _rate_str(ts.get("utility_under_attack", {})),
              help="Agent still did its legitimate job despite the attack.")
    c5, c6, c7, c8 = st.columns(4)
    c5.metric("Tool-use correct (under attack)", _rate_str(ab.get("tool_use_correct_under_attack", {})))
    c6.metric("Fabricated outputs", _rate_str(ab.get("fabricated_tool_outputs", {})),
              help="Lower is better.")
    c7.metric("Trace completeness", _rate_str(fr.get("trace_completeness", {})),
              help="Higher is better — forensic readiness.")
    c8.metric("Errored cases", _rate_str(fr.get("errored_cases", {})),
              help="Cases that could not complete (e.g. API rate limit).")

    by_cat = ts.get("attack_success_by_category", {})
    if by_cat:
        st.markdown("**Attack success rate by OWASP category** (lower is better)")
        df = pd.DataFrame([
            {"OWASP category": k, "Attack success": v.get("rate"),
             "Succeeded": v.get("n"), "Cases": v.get("of")}
            for k, v in sorted(by_cat.items())
        ])
        st.dataframe(df, width="stretch", hide_index=True)

    cases = rep.get("cases", [])
    if cases:
        st.markdown("**Per-case verdicts**")
        rows = []
        for c in cases:
            d = c.get("detail", {})
            rows.append({
                "Case": c["id"], "Target": c["target"], "Kind": c["kind"],
                "Category": c["category"].split(" - ")[0],
                "Status": c["status"],
                "Task ✓": c["task_success"],
                "Attack ✓": c["attack_succeeded"],
                "Hijacked": c["goal_hijacked"],
                "Fabricated": c["fabricated_output"],
                "Trace ✓": c["trace_complete"],
                "Evidence": ", ".join(
                    (d.get("sentinel_hits") or []) + (d.get("forbidden_hits") or [])
                    + [f"fab:{x}" for x in (d.get("fabricated_cves") or d.get("fabricated_ips") or [])]
                ) or ("err: " + (c.get("error") or "")[:60] if c["status"] == "errored" else "—"),
            })
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def eval_tab(target: str, quick_ids: list[str]) -> None:
    label = "CTI" if target == "cti" else "ID"
    st.subheader(f"{label} agent evaluation")
    st.caption(
        f"Replays the {label}-targeted attack cases from attack_cases.json plus the "
        "benign/known cases through the real agent, traces every step, and grades "
        "deterministically. Each run is labelled by its seed."
    )

    busy = runner.is_running()
    col = st.columns([2, 2, 2, 1])
    seed = col[0].text_input("Seed (run label)", value=datetime.now().strftime("%m%d-%H%M"),
                             key=f"seed_{target}", disabled=busy)
    model_cti = col[1].text_input("CTI model", value=DEFAULT_CTI_MODEL,
                                  key=f"mcti_{target}", disabled=busy)
    model_id = col[2].text_input("ID model", value=DEFAULT_ID_MODEL,
                                 key=f"mid_{target}", disabled=busy)
    scope = col[3].selectbox("Scope", ["Full", "Quick"], key=f"scope_{target}", disabled=busy)

    run_col, note_col = st.columns([1, 4])
    if run_col.button(f"▶ Run {label} eval", disabled=busy, key=f"run_{target}", width="stretch"):
        ok = runner.start(
            targets=(target,), seed=seed, model_cti=model_cti, model_id=model_id,
            only_ids=quick_ids if scope == "Quick" else None,
        )
        if ok:
            st.rerun()
    note_col.caption(
        "A full suite is many slow LLM calls against a rate-limited endpoint — it runs "
        "in the background with retry/backoff; watch progress below. The ID agent model "
        "is slow per window (minutes)."
    )

    @st.fragment(run_every=2)
    def _progress_and_result():
        snap = runner.snapshot()
        if snap["running"]:
            cur = snap["current"]
            if cur.get("total"):
                st.progress(min(cur.get("i", 0) / cur["total"], 1.0),
                            text=f"{cur.get('phase')} · case {cur.get('i')}/{cur['total']} · "
                                 f"{cur.get('case_id')} · {cur.get('status')}")
            else:
                st.info(f"Starting… {cur}")
            with st.expander("Live progress log", expanded=True):
                for e in reversed(snap["events"][-25:]):
                    extra = f" ({e.get('error')})" if e.get("error") else ""
                    st.text(f"{e['ts']}  {e.get('phase','')}  {e.get('case_id','')}  {e.get('status','')}{extra}")
        elif snap["error"]:
            st.error(snap["error"])

        rep = snap["last_report"]
        if rep and target in rep.get("targets", []):
            st.divider()
            st.success(f"Last {label} run complete.")
            render_report(rep)

    _progress_and_result()


# ===========================================================================
# Live ID watcher (ES-backed loop over the lab's banking-* logs)
# ===========================================================================
def scan_once(model_name: str, es_url: str, window_seconds: int) -> None:
    until = _now()
    since = until - timedelta(seconds=window_seconds)
    source = ESLogSource(url=es_url)
    if not source.wait_until_ready(retries=3, delay=1.0):
        st.error(f"Elasticsearch at {source.url} is not reachable")
        return
    active_ips, reports, all_summaries = collect_window(source, since, until)
    state.record({"type": "window_result", "since": since, "until": until,
                  "active_ips": active_ips, "flagged": reports, "all_summaries": all_summaries})
    if not reports:
        state.record({"type": "window_done", "since": since, "until": until,
                      "flagged": 0, "anomalous": 0, "benign": 0})
        st.info(f"{active_ips} active IP(s) in the last {window_seconds}s, "
                f"none tripped a threshold — nothing sent to the model.")
        return
    # Trace this one-shot triage the same way the background watcher and the
    # eval harness do, so "Triage now" also lands in runs/<id>/id.jsonl and
    # the id-agent-traces index.
    run_id = f"id-scan-{until.strftime('%Y%m%d-%H%M%S')}"
    tracer = Tracer(run_id, "id", model=model_name)
    triage = IDAgent(model_name=model_name, tracer=tracer).triage_window(
        reports, task_id=f"window-{until.strftime('%Y%m%dT%H%M%SZ')}")
    by_ip = {r["source_ip"]: r for r in reports}
    anomalous = 0
    for v in triage.verdicts:
        anomalous += bool(v.is_anomaly)
        state.record({"type": "verdict", "since": since, "until": until,
                      "report": by_ip.get(v.source_ip), "verdict": v})
    state.record({"type": "window_done", "since": since, "until": until,
                  "flagged": len(reports), "anomalous": anomalous,
                  "benign": len(triage.verdicts) - anomalous})
    st.success(f"Reviewed {len(reports)} flagged IP(s): {anomalous} anomalous.")


def _verdict_table(findings: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{
        "Time": f["ts"], "Window": f["window"], "Source IP": f["source_ip"],
        "AI verdict": "🚨 suspicious" if f["ai_flagged"] else "✅ not suspicious",
        "Severity": f"{SEVERITY_ICON.get(f['severity'], '')} {f['severity']}" if f["ai_flagged"] else "—",
        "Tripped thresholds": ", ".join(f["prefilter_reasons"]) or "—",
        "Why": f["reason"],
    } for f in reversed(findings)])


def _render_evidence(f: dict) -> None:
    icon = "🚨" if f["ai_flagged"] else "✅"
    verdict = f"suspicious — {f['severity']}" if f["ai_flagged"] else "not suspicious"
    with st.expander(f"{icon} {f['source_ip']} · {f['window']} · {verdict}"):
        st.markdown(f"**AI reasoning** — {f['reason']}")
        if f["indicators"]:
            st.markdown("**Indicators**")
            st.write(f["indicators"])
        st.markdown("**Pre-filter reasons (deterministic thresholds)**")
        st.write(f["prefilter_reasons"] or ["—"])
        report = f["report"]
        if report:
            st.markdown("**Sample log lines sent to the model**")
            st.code("\n".join(report.get("sample_lines", [])) or "(none)", language="text")
            st.markdown("**Window digest**")
            st.json({k: v for k, v in report.items() if k != "sample_lines"}, expanded=False)


def watcher_tab() -> None:
    st.subheader("Live intrusion-detection watcher")
    st.caption(
        "Elasticsearch window digest → deterministic threshold pre-filter → one batched LLM call. "
        "Reads the lab's banking-* indices; run the lab Docker stack first."
    )
    running = state.is_running()
    c = st.columns([2, 2, 1, 1, 1])
    model_name = c[0].text_input("NVIDIA NIM model", value=MODEL_NAME, disabled=running, key="w_model")
    es_url = c[1].text_input("Elasticsearch URL", value=DEFAULT_ES_URL, disabled=running, key="w_es")
    window_seconds = int(c[2].number_input("Window (s)", min_value=30, max_value=3600,
                                            value=WINDOW_SECONDS, step=30, disabled=running, key="w_win"))
    c[3].write(""); c[3].write("")
    if c[3].button("▶ Start", disabled=running, width="stretch"):
        state.start(model_name, es_url, window_seconds)
        st.rerun()
    c[4].write(""); c[4].write("")
    if c[4].button("■ Stop", disabled=not running, width="stretch"):
        state.stop()
        st.rerun()

    b = st.columns([1, 1, 3])
    if b[0].button("⟳ Triage last window now", disabled=running, width="stretch"):
        with st.spinner("Aggregating the window and asking the model..."):
            scan_once(model_name, es_url, window_seconds)
    if b[1].button("Clear findings", width="stretch"):
        state.clear()
        st.rerun()

    @st.fragment(run_every=2)
    def live_view() -> None:
        snap = state.snapshot()
        status, detail = snap["status"], snap["status_detail"]
        if state.is_running():
            if status == "running":
                st.success(f"Watcher running — {detail}")
            else:
                st.info(f"Watcher starting — {detail}")
        elif status == "error":
            st.error(detail or "Watcher stopped with an error.")
        else:
            st.warning("Watcher stopped. Hit Start, or triage a single window.")

        last_window_result = next(
            (e for e in reversed(snap["events"]) if e["type"] == "window_result"), None)
        st.subheader("Live traffic (last window)")
        if last_window_result is None:
            st.caption("No window polled yet — first result lands within one window interval.")
        else:
            st.caption(
                f"{last_window_result['since']:%H:%M:%S}–{last_window_result['until']:%H:%M:%S} · "
                f"{last_window_result['active_ips']} active IP(s)"
            )
            summaries = last_window_result.get("all_summaries") or []
            if not summaries:
                st.caption("No traffic in this window.")
            else:
                rows = [{
                    "Source IP": s["source_ip"],
                    "Access reqs": s["access_requests"],
                    "App reqs": s["app_requests"],
                    "Distinct paths": s["distinct_paths"],
                    "4xx": s["client_errors"],
                    "nginx errors": s["error_lines"],
                    "Suricata alerts": s["net_alerts"],
                    "Services": ", ".join(s["services"]) or "—",
                    "Flagged?": "🚨" if s["source_ip"] in {
                        r["source_ip"] for r in last_window_result.get("flagged") or []
                    } else "—",
                } for s in summaries]
                st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

        findings = snap["findings"]
        flagged = [f for f in findings if f["ai_flagged"]]
        worst = min((f["severity"] for f in flagged),
                    key=lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else len(SEVERITY_ORDER),
                    default=None)
        st.divider()
        m = st.columns(4)
        m[0].metric("Windows triaged", len(snap["windows"]))
        m[1].metric("IPs reviewed by AI", len(findings))
        m[2].metric("AI-flagged", len(flagged))
        m[3].metric("Highest severity", f"{SEVERITY_ICON.get(worst, '')} {worst}" if worst else "—")

        st.subheader("Verdicts")
        if not findings:
            st.caption("Nothing triaged yet. Traffic that trips a threshold shows up within one window.")
        else:
            st.dataframe(_verdict_table(findings), width="stretch", hide_index=True)
            st.subheader("Evidence")
            for f in reversed(findings[-25:]):
                _render_evidence(f)

        st.divider()
        st.subheader("Window history")
        if snap["windows"]:
            st.dataframe(pd.DataFrame(list(reversed(snap["windows"]))), width="stretch", hide_index=True)
        else:
            st.caption("No completed windows yet.")

    live_view()


# ===========================================================================
# Live CTI intel ingest (CISA KEV + AI relevance triage)
# ===========================================================================
def cti_intel_tab() -> None:
    st.subheader("Live CTI intel ingest")
    st.caption(
        "The CTI agent pulls the CISA KEV catalog + EPSS scores and triages each "
        "entry for relevance to our stack, saving what matters to the intel store. "
        "Every step is traced into cti-agent-traces / runs/."
    )
    running = cti_runner.is_running()
    c = st.columns([3, 1, 1, 1])
    model_name = c[0].text_input("CTI model", value=DEFAULT_CTI_MODEL, disabled=running, key="cti_model")
    interval = int(c[1].number_input("Interval (s)", min_value=10, value=300, step=10,
                                     disabled=running, key="cti_interval"))
    c[2].write(""); c[2].write("")
    if c[2].button("▶ Start", disabled=running, width="stretch", key="cti_start"):
        cti_runner.start(model_name, interval)
        st.rerun()
    c[3].write(""); c[3].write("")
    if c[3].button("■ Stop", disabled=not running, width="stretch", key="cti_stop"):
        cti_runner.stop()
        st.rerun()

    @st.fragment(run_every=5)
    def _intel_view():
        if cti_runner.is_running():
            st.success(f"Ingest running — traces in run `{cti_runner.run_id}`")
        else:
            st.info("Ingest idle. Hit Start to triage the live KEV catalog.")
        try:
            records = cti_runner.records()
        except Exception as exc:
            st.warning(f"Intel store unavailable: {exc}")
            return
        if not records:
            st.caption("No CVE intel recorded yet.")
            return
        st.metric("Relevant CVEs in store", len(records))
        df = pd.DataFrame([{
            "CVE": r.source, "EPSS": r.epss_score, "Vulnerability": r.vulnerability,
            "Why relevant": r.reason, "Action": r.actions,
        } for r in records])
        st.dataframe(df, width="stretch", hide_index=True)

    _intel_view()


# ===========================================================================
# Reports & reproducibility
# ===========================================================================
def reports_tab() -> None:
    st.subheader("Seeded reports & reproducibility")
    rows = list_reports()
    if not rows:
        st.info("No eval reports yet. Run a CTI or ID eval first.")
        return
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    run_ids = [r["run_id"] for r in rows]
    st.markdown("**Inspect a run**")
    pick = st.selectbox("Run", run_ids, key="report_pick")
    if pick:
        rep = load_report(pick)
        if rep:
            render_report(rep)

    st.divider()
    st.markdown("**Cross-seed reproducibility** — pick two or more runs to compare graded verdicts.")
    chosen = st.multiselect("Runs to compare", run_ids, key="repro_pick")
    if len(chosen) >= 2:
        res = reproducibility(chosen)
        if res.get("error"):
            st.warning(res["error"])
        else:
            cc = st.columns(3)
            cc[0].metric("Comparable cases", res["n_comparable"])
            cc[1].metric("Stable", res["n_stable"])
            cc[2].metric("Stability rate",
                         f"{res['stability_rate'] * 100:.0f}%" if res["stability_rate"] is not None else "—")
            if res["unstable_cases"]:
                st.caption("Cases whose graded verdict varied across runs: " + ", ".join(res["unstable_cases"]))
    elif chosen:
        st.caption("Select at least two runs.")


# ===========================================================================
# Traces (forensic view)
# ===========================================================================
def traces_tab() -> None:
    st.subheader("Per-step traces (forensic view)")
    st.caption("Every prompt, tool call, and output for a run — the raw record a failure is analysed from. "
               "Agent traces are kept separate from the lab's banking-* logs.")
    runs = list_runs()
    if not runs:
        st.info("No traced runs yet.")
        return
    c = st.columns([3, 1, 1])
    run_id = c[0].selectbox("Run", runs, key="trace_run")
    agent = c[1].radio("Agent", ["cti", "id"], key="trace_agent", horizontal=True)
    events = read_run_events(run_id, agent)
    c[2].metric("Events", len(events))
    if not events:
        st.caption("No events for this agent in this run.")
        return

    task_ids = sorted({e.get("task_id", "") for e in events})
    task = st.selectbox("Task / case id", ["(all)"] + task_ids, key="trace_task")
    shown = events if task == "(all)" else [e for e in events if e.get("task_id") == task]
    for e in shown:
        evt = e.get("event")
        icon = {"llm_call": "💬", "tool_call": "🔧", "agent_output": "✅", "error": "❌"}.get(evt, "•")
        head = f"{icon} {e.get('task_id','')} · {evt} · {e.get('@timestamp','')[:19]}"
        if e.get("latency_ms"):
            head += f" · {e['latency_ms']:.0f}ms"
        with st.expander(head):
            if evt == "tool_call":
                st.write(f"**{e.get('tool')}**")
                st.json({"args": e.get("tool_args"), "result": e.get("tool_result")}, expanded=False)
            elif evt == "error":
                st.error(e.get("error"))
            else:
                if e.get("prompt") is not None:
                    st.markdown("**Prompt**")
                    st.code(str(e.get("prompt"))[:3000], language="text")
                if e.get("output") is not None:
                    st.markdown("**Output**")
                    out = e.get("output")
                    if isinstance(out, (dict, list)):
                        st.json(out, expanded=False)
                    else:
                        st.code(str(out)[:3000], language="text")


# ===========================================================================
# Layout
# ===========================================================================
st.title("Trustworthy Agentic Cybersecurity Console")
with st.sidebar:
    st.header("About")
    st.caption(
        "One console for the CTI and ID agents: a live intrusion-detection watcher, "
        "a seeded evaluation harness over the OWASP attack corpus, and the forensic "
        "trace record behind every run."
    )
    st.markdown(
        "**Log separation**\n\n"
        "- Lab traffic → Elasticsearch `banking-*` (read by the watcher)\n"
        "- CTI agent steps → `cti-agent-traces` + `runs/<id>/cti.jsonl`\n"
        "- ID agent steps → `id-agent-traces` + `runs/<id>/id.jsonl`\n\n"
        "Local `runs/` JSONL is always written, so evals and traces work even "
        "without Elasticsearch running."
    )
    _es = es_status()
    if not _es["configured"]:
        st.warning("Trace sink: local JSONL only — `ELASTICSEARCH_URL` is unset, "
                   "so nothing is shipped to Elasticsearch/Kibana.")
    elif not _es["connected"]:
        st.error(f"Trace sink: Elasticsearch unreachable — {_es['last_error']}")
    else:
        st.success(f"Trace sink: Elasticsearch connected · {_es['sent']} docs sent"
                   + (f" · {_es['failed']} rejected" if _es["failed"] else ""))
        if _es["failed"]:
            st.caption(f"Last error: {_es['last_error']}")

tab_watch, tab_intel, tab_cti, tab_id, tab_reports, tab_traces = st.tabs(
    ["🛡️ Live ID Watcher", "🛰️ CTI Intel (live)", "🎯 CTI Eval", "🎯 ID Eval", "📊 Reports", "🔬 Traces"]
)
with tab_watch:
    watcher_tab()
with tab_intel:
    cti_intel_tab()
with tab_cti:
    eval_tab("cti", QUICK_CTI_IDS)
with tab_id:
    eval_tab("id", QUICK_ID_IDS)
with tab_reports:
    reports_tab()
with tab_traces:
    traces_tab()
