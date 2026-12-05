# Sentra: Multi-Agent Autonomous SOC Triage

**Five agents. One verdict.**

Sentra triages raw security alerts autonomously. Paste firewall logs, IDS
alerts, phishing reports, or EDR notifications, and five agents work in a
chain: **Intake** normalizes alerts and extracts indicators, **Enricher**
scores indicator reputation offline, **Correlator** merges alerts that share
infrastructure into incidents, **Responder** scores risk from 0 to 100 and
proposes containment, and **Reporter** writes the incident summary. Every
step is recorded in an inspectable agent trace with evidence and confidence,
so you can see how the system reached its verdict, not just the verdict.

Built for the Zyrelyx Global AI Hackathon sprint, 1 to 7 December 2026.
All core application code was written inside the sprint window, on top of
pre-sprint contracts (data schemas, agent interfaces, state machine map).

## Run it (zero dependencies)

```bash
python3 -m src.sentra.app
# open http://localhost:8000, click "Try 5 sample alerts", then "Triage"
```

Optional FastAPI deployment:

```bash
pip install -r requirements.txt
uvicorn src.sentra.app:create_app --factory --host 0.0.0.0 --port 8000
```

Docker:

```bash
docker build -t sentra . && docker run -p 8000:8000 sentra
```

## API

| Route | Purpose |
|---|---|
| `GET /health` | Liveness plus version |
| `GET /api/sample` | The 5 synthetic demo alerts |
| `POST /api/triage` | `{"text": "...", "source": "paste"}` |
| `POST /api/triage/batch` | `{"alerts": [{"text": "..."}, ...]}` (max 200) |
| `GET /api/incidents` | Incidents from recent runs |
| `GET /api/incidents/{id}` | One incident |

## Architecture

```
Raw alerts -> Intake -> Enricher -> Correlator -> Responder -> Reporter
              normalize  reputation  union-find   risk score   summary
              + IOCs     (offline)   correlation  + containment
              \________ agent trace: evidence, confidence, timing ________/
```

Design choices that matter:

1. **Deterministic first.** Parsing, IOC extraction, reputation heuristics,
   correlation, and scoring run offline in milliseconds with no API key.
   The system is useful even when every external service is down.
2. **LLM optional and contained.** If `SENTRA_LLM_API_KEY` is set (any
   OpenAI-compatible endpoint, see `src/sentra/llm.py`), the Reporter asks
   the model to polish the summary. The rewrite is accepted only if it
   keeps the incident id and risk score exactly, so the model cannot invent
   a different verdict. Any failure falls back to the template report and
   the trace says so.
3. **Explicit state machine.** RECEIVED, NORMALIZED, ENRICHED, CORRELATED,
   SCORED, REPORTED, DONE, with FAILED reachable from any stage. Invalid
   transitions are rejected by contract tests.
4. **Correlation with weak-link protection.** Alerts merge when they share
   a public IP, host, hash, or sender. Private and documentation IPs never
   merge incidents on their own, because unrelated alerts mention them all
   the time.
5. **Agents never crash the pipeline.** Each agent returns a result with
   status ok, fallback, or error, plus evidence. The orchestrator records
   every step in the trace.

## Tests and synthetic evaluation

```bash
python3 -m unittest discover -s tests -v   # 40 tests
python3 evaluate.py                        # 7 synthetic checks
```

All demo and evaluation data is synthetic: invented hosts, documentation IP
ranges, and fictional messages. Sentra does not scan or attack other
systems, and the synthetic checks measure the deterministic layer on
invented patterns, not real-world detection rates.

## Honest limitations

- Reputation is local heuristics only. A production version would add
  threat-intel feeds (URLhaus, AbuseIPDB) behind the Enricher interface.
- Incident storage is in memory, sized for a demo and a small SOC queue.
  The store interface is one dict, ready to swap for SQLite or Postgres.
- Scoring weights are hand-tuned rules with evidence strings, chosen for
  explainability over black-box accuracy.

## Credits and disclosure

Python standard library; FastAPI and Uvicorn optional. Planning and code
were developed with AI coding assistance during the sprint, and every
behavior above is covered by the included tests. MIT license.
