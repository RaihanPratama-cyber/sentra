"""HTTP layer for Sentra.

Two ways to run, same routes:
  python3 -m src.sentra.app            stdlib server, zero dependencies
  uvicorn src.sentra.app:create_app --factory   FastAPI, if installed

Routes:
  GET  /health                    liveness plus version
  GET  /api/sample                the 5 synthetic demo alerts
  POST /api/triage                {"text": ..., "source": ...}
  POST /api/triage/batch          {"alerts": [{"text": ...}, ...]}
  GET  /api/incidents             incidents from recent runs
  GET  /api/incidents/{id}        one incident
  GET  /                          single-page UI
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .orchestrator import Orchestrator, serialize_result
from .sample_data import SAMPLE_ALERTS
from .schemas import RawAlert

VERSION = "1.0.0"
ROUTES = [
    ("GET", "/health", "Liveness check, returns ok + version."),
    ("POST", "/api/triage", "Triage one raw alert, return TriageResult."),
    ("POST", "/api/triage/batch", "Triage many raw alerts at once."),
    ("GET", "/api/incidents", "List stored incidents."),
    ("GET", "/api/incidents/{incident_id}", "One incident + full trace."),
    ("GET", "/", "Serve the single-page UI."),
]

_orchestrator = Orchestrator()


def triage_payload(body):
    """Shared request handling for both servers. Returns (status, dict)."""
    if not isinstance(body, dict):
        return 400, {"error": "JSON object expected"}
    if "alerts" in body:
        raw = [RawAlert(source=a.get("source", "paste"),
                        text=a.get("text", ""))
               for a in body.get("alerts") or [] if isinstance(a, dict)]
    else:
        raw = [RawAlert(source=body.get("source", "paste"),
                        text=body.get("text", ""))]
    raw = [r for r in raw if r.text.strip()]
    if not raw:
        return 400, {"error": "no alert text provided"}
    if len(raw) > 200:
        return 400, {"error": "at most 200 alerts per batch"}
    return 200, serialize_result(_orchestrator.run_batch(raw))


def create_app():
    """Build the FastAPI app. Raises RuntimeError if FastAPI is missing."""
    try:
        from fastapi import FastAPI, Request
        from fastapi.responses import HTMLResponse, JSONResponse
    except ImportError as exc:
        raise RuntimeError(
            "FastAPI is not installed. Install requirements.txt first, or "
            "run the zero-dependency server: python3 -m src.sentra.app"
        ) from exc
    app = FastAPI(title="Sentra: Multi-Agent SOC Triage", version=VERSION)

    @app.get("/health")
    def health():
        return {"status": "ok", "version": VERSION}

    @app.get("/api/sample")
    def sample():
        return {"alerts": SAMPLE_ALERTS}

    @app.post("/api/triage")
    async def triage(request: Request):
        status, payload = triage_payload(await request.json())
        return JSONResponse(payload, status_code=status)

    @app.post("/api/triage/batch")
    async def triage_batch(request: Request):
        status, payload = triage_payload(await request.json())
        return JSONResponse(payload, status_code=status)

    @app.get("/api/incidents")
    def incidents():
        return {"incidents": list(_orchestrator.store.values())}

    @app.get("/api/incidents/{incident_id}")
    def incident(incident_id: str):
        found = _orchestrator.store.get(incident_id)
        if not found:
            return JSONResponse({"error": "not found"}, status_code=404)
        return found

    @app.get("/", response_class=HTMLResponse)
    def index():
        return UI_HTML

    return app


class _Handler(BaseHTTPRequestHandler):
    def _send(self, status, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, UI_HTML, "text/html; charset=utf-8")
        elif self.path == "/health":
            self._send(200, json.dumps({"status": "ok", "version": VERSION}))
        elif self.path == "/api/sample":
            self._send(200, json.dumps({"alerts": SAMPLE_ALERTS}))
        elif self.path == "/api/incidents":
            self._send(200, json.dumps(
                {"incidents": list(_orchestrator.store.values())}))
        elif self.path.startswith("/api/incidents/"):
            found = _orchestrator.store.get(self.path.rsplit("/", 1)[-1])
            if found:
                self._send(200, json.dumps(found))
            else:
                self._send(404, json.dumps({"error": "not found"}))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        if self.path not in ("/api/triage", "/api/triage/batch"):
            self._send(404, json.dumps({"error": "not found"}))
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._send(400, json.dumps({"error": "invalid JSON"}))
            return
        status, payload = triage_payload(body)
        self._send(status, json.dumps(payload))

    def log_message(self, *args):
        pass


def main():
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), _Handler)
    print(f"Sentra running at http://localhost:{port} (Ctrl+C to stop)")
    server.serve_forever()


UI_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentra: Multi-Agent SOC Triage</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b1220;color:#e6edf3;margin:0;padding:24px}
main{max-width:960px;margin:auto}
h1{margin:0}.tag{color:#7ee787;font-weight:600}
.card{background:#111a2e;border:1px solid #233252;border-radius:12px;padding:16px;margin:16px 0}
textarea{width:100%;min-height:130px;background:#0b1220;color:#e6edf3;border:1px solid #233252;border-radius:8px;padding:10px;box-sizing:border-box}
button{background:#1f6feb;color:#fff;border:0;border-radius:8px;padding:10px 18px;cursor:pointer;font-weight:600;margin-right:8px}
button.secondary{background:#233252}
.score{font-size:2rem;font-weight:800}
.critical{color:#ff7b72}.high{color:#ffa657}.medium{color:#e3b341}.low{color:#7ee787}
details{margin:8px 0}summary{cursor:pointer;color:#79c0ff}
li{margin:4px 0}.muted{color:#8b949e}
</style></head><body><main>
<h1>Sentra</h1><p class="tag">Five agents. One verdict.</p>
<p class="muted">Paste raw security alerts, one per line. Intake, Enricher,
Correlator, Responder, and Reporter triage them into scored incidents with a
fully inspectable agent trace. Deterministic first, LLM optional.</p>
<div class="card">
<textarea id="input" placeholder="Paste alerts here, one per line"></textarea>
<p><button class="secondary" onclick="loadSample()">Try 5 sample alerts</button>
<button onclick="triage()">Triage</button> <span id="status" class="muted"></span></p>
</div>
<div id="results"></div>
<script>
const $=id=>document.getElementById(id);
async function loadSample(){
  const r=await fetch('/api/sample');const d=await r.json();
  $('input').value=d.alerts.map(a=>a.text).join('\\n');
  $('status').textContent=d.alerts.length+' synthetic alerts loaded';
}
async function triage(){
  const lines=$('input').value.split('\\n').map(s=>s.trim()).filter(Boolean);
  if(!lines.length){$('status').textContent='Paste at least one alert first.';return;}
  $('status').textContent='Agents working...';
  const r=await fetch('/api/triage/batch',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({alerts:lines.map(text=>({source:'paste',text}))})});
  const d=await r.json();
  if(!r.ok){$('status').textContent=d.error||'error';return;}
  $('status').textContent=d.alerts_processed+' alerts, '+d.incidents.length+
    ' incidents, '+d.total_ms+' ms';
  let h='<div class="card"><h2>Agent trace</h2>';
  for(const t of d.trace){
    h+='<details open><summary>'+t.agent+' ('+t.status+', '+t.duration_ms+
       ' ms, confidence '+Math.round(t.confidence*100)+'%)</summary><ul>'+
       t.evidence.map(e=>'<li>'+e+'</li>').join('')+'</ul></details>';
  }
  h+='</div>';
  for(const i of d.incidents){
    h+='<div class="card"><span class="score '+i.severity+'">'+i.risk_score+
       '/100</span> <strong>'+i.id+'</strong> '+i.severity+
       ' severity, alerts '+i.alert_ids.join(', ')+
       '<p>'+i.summary+'</p><strong>Containment</strong><ul>'+
       i.containment_steps.map(s=>'<li>'+s+'</li>').join('')+'</ul></div>';
  }
  $('results').innerHTML=h;
}
</script></main></body></html>"""


if __name__ == "__main__":
    main()
