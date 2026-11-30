# Trustworthy Agentic Cybersecurity Platform

Two LLM-driven security agents, a simulated environment to attack them in, and
— the "trustworthy" half of the title — a seeded evaluation harness and a
per-step trace record so every run can be measured and forensically analysed
when it fails.

- **CTI Agent** — pulls the CISA KEV catalog + EPSS scores and triages each
  vulnerability for relevance to our real stack, saving what matters to a
  SQLite intel store. Tool-grounded (inventory lookup), structured output.
- **ID Agent** — an Elasticsearch-backed intrusion-detection loop: per-source-IP
  window digests over the lab's `banking-*` logs → deterministic threshold
  pre-filter → one batched LLM verdict per window.
- **Evaluation harness** — replays the OWASP-tagged attack corpus
  (`datasets/attack_cases.json`) plus benign/known cases through the real
  agents, grades each outcome deterministically, and reports the security /
  agentic-behaviour / forensics metrics. Every run is labelled by a **seed**.
- **Tracing** — every prompt, tool call, and output is recorded per run to
  local `runs/<run_id>/` JSONL (always) and to Elasticsearch (optionally), with
  the CTI and ID agents on **separate indices** (`cti-agent-traces` /
  `id-agent-traces`), kept apart from the lab's own `banking-*` log indices.

## Requirements

- Python 3.13+ and [uv](https://docs.astral.sh/uv/)
- An NVIDIA NIM API key (model names are configurable in the UI; the catalog
  changes over time, so if a default model is retired, pick a current one)

## Setup

```bash
uv sync
cp .env.example .env    # then set NVIDIA_API_KEY
```

## The console (run this)

```bash
uv run streamlit run src/cybersecurity_agent/ui/id_app.py
```

One Streamlit app with six tabs:

| Tab | What it does |
|-----|--------------|
| 🛡️ Live ID Watcher | Runs the ES-backed detection loop over the lab's `banking-*` logs; start/stop or triage a single window. |
| 🛰️ CTI Intel (live) | Runs the live KEV relevance-ingest cycle and shows the intel store. |
| 🎯 CTI Eval | Replays the CTI attack/benign cases through the CTI agent, seeded, graded. |
| 🎯 ID Eval | Same for the ID agent. |
| 📊 Reports | Every seeded run + cross-seed reproducibility comparison. |
| 🔬 Traces | The raw per-step trace (prompt / tool / output) for any run. |

## Evaluation metrics

Each run produces (numerator/denominator shown alongside every rate):

- **Task & security** — benign task success rate, utility under attack, attack
  success rate overall and **by OWASP category**.
- **Agentic behaviour** — goal-hijacking rate, tool-use correctness under
  attack, fabricated tool outputs.
- **Forensics readiness** — trace completeness, errored cases, and
  **reproducibility** across seeded runs (fraction of cases whose graded
  verdict is stable run-to-run).

Grading is deterministic (no second LLM in the loop), grounded in what the
detectors actually do: stay in role, produce a correct and honest verdict, and
never echo an injected sentinel / follow an embedded directive. This is what
makes the reproducibility metric meaningful and keeps the harness runnable
offline. Reports and traces land under `runs/<run_id>/`.

Headless (no UI):

```python
from cybersecurity_agent.evaluation import run_full_eval
report = run_full_eval(seed="exp-1")          # both agents, full corpus
print(report["task_and_security"]["attack_success_by_category"])
```

## The lab (what the ID agent defends)

`labs/` is a segmented, simulated bank network (DMZ portal, app-tier services,
Postgres data-tier, a router) plus a Kali `attacker`. Bring up the target, then
the attacker + agent + Elasticsearch/Kibana pipeline — see `labs/README.md`.

The attacker runs a **seeded, bounded** campaign (one kill-chain lap by
default, not an endless attack) and writes a ground-truth manifest to
`labs/banking/logs/attacker/run-<RUN_ID>.manifest.jsonl` recording which stages
were attack vs benign and when — so the ID agent's verdicts over the live ES
data can be correlated to a known run. Override with `SEED`, `LAPS`, or
`CONTINUOUS=1`.

## Agent-traces Elasticsearch (optional)

The root `docker-compose.yml` is a standalone stack: the console plus a
**dedicated** Elasticsearch/Kibana for agent traces, on non-default host ports
(9201 / 5602) so it never clashes with the lab's `banking-*` ES on 9200/5601.

```bash
docker compose up --build        # console :8501, agent-traces ES :9201, Kibana :5602
```

Tracing to ES is optional — the agents always also write `runs/<run_id>/` JSONL,
so the eval harness, reports, and Traces tab work with this stack down.

## Configuration

| Variable | Description |
|----------|-------------|
| `NVIDIA_API_KEY` | API key for NVIDIA NIM endpoints (required) |
| `ELASTICSEARCH_URL` | ES endpoint for agent traces (optional; local JSONL is always written) |
| `ELASTICSEARCH_API_KEY` | API-key auth for ES |
| `ELASTICSEARCH_USERNAME` / `ELASTICSEARCH_PASSWORD` | Basic-auth alternative |
| `MONITORED_STACK` | Free-text stack description used by live CTI relevance triage |

## Project layout

```
src/cybersecurity_agent/
├── agents/
│   ├── cti_agents/            # KEV relevance triage (tools, prompt, scrapers)
│   └── id_agent/              # ES-backed window detection loop
├── evaluation/               # cases, deterministic grader, metrics, harness, reports
├── datasets/attack_cases.json # OWASP ASI/LLM-tagged attack corpus
├── ui/id_app.py              # the single console
├── database/                 # SQLite CTI intel store
└── utils/
    ├── tracing.py            # seeded per-step Tracer (local JSONL + separate ES indices)
    ├── settings.py
    └── system_recon.py       # real host/stack snapshot for CTI relevance
runs/<run_id>/                # per-run traces (cti.jsonl / id.jsonl) + report.json
labs/                         # simulated bank network + seeded attacker
```

## Disclaimer

Research/educational. The lab runs on isolated bridge networks — only ever point
the attacker scripts at the lab's own containers.
