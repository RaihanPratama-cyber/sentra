"""Framework contract tests for Sentra (pre-sprint).

These tests verify ONLY the scaffolding: schemas construct, agent
interfaces exist, the state-machine contract is complete, fixtures
parse, and the app factory behaves. Stub agents are defined INSIDE
this file (test doubles, not app code).

Run from the pack root:  python3 -m unittest discover -s tests -v
Expected: 14 tests, all passing. No third-party dependencies.
"""

import importlib.util
import json
import os
import unittest

from src.sentra import agents as agents_mod
from src.sentra import app as app_mod
from src.sentra import orchestrator as orch_mod
from src.sentra import schemas


class StubAgent(agents_mod.BaseAgent):
    """Test double only — proves the ABC contract, not app logic."""

    @property
    def name(self):
        return "stub"

    def run(self, data):
        return agents_mod.AgentResult(agent=self.name, payload=data)

    def describe(self):
        return "Stub agent for contract tests."


class TestSchemas(unittest.TestCase):
    def test_raw_alert_fields(self):
        raw = schemas.RawAlert(source="paste", text="hello")
        self.assertEqual(raw.source, "paste")
        self.assertEqual(raw.text, "hello")
        self.assertEqual(raw.metadata, {})

    def test_alert_default_iocs_empty(self):
        alert = schemas.Alert(id="A-1", source="api", text="x")
        self.assertEqual(alert.iocs, [])
        self.assertEqual(alert.severity_raw, "unknown")
        self.assertEqual(alert.text_hash, "")

    def test_enrichment_fields(self):
        enr = schemas.Enrichment(ioc="evil.example", ioc_type="domain")
        self.assertEqual(enr.reputation, "unknown")
        self.assertEqual(enr.ioc_type, "domain")

    def test_incident_defaults(self):
        inc = schemas.Incident(id="INC-1")
        self.assertEqual(inc.risk_score, 0)
        self.assertEqual(inc.alert_ids, [])
        self.assertEqual(inc.containment_steps, [])
        self.assertEqual(inc.confidence, 0.0)

    def test_trace_step_fields(self):
        step = schemas.TraceStep(agent="intake", status="ok")
        self.assertEqual(step.evidence, [])
        self.assertEqual(step.duration_ms, 0.0)

    def test_triage_result_fields(self):
        res = schemas.TriageResult(alerts_processed=3)
        self.assertEqual(res.incidents, [])
        self.assertEqual(res.trace, [])
        self.assertEqual(res.alerts_processed, 3)


class TestAgentContract(unittest.TestCase):
    def test_agent_abc_not_instantiable(self):
        with self.assertRaises(TypeError):
            agents_mod.BaseAgent()

    def test_stub_agent_conforms(self):
        stub = StubAgent()
        self.assertEqual(stub.name, "stub")
        result = stub.run({"k": 1})
        self.assertIsInstance(result, agents_mod.AgentResult)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload, {"k": 1})
        self.assertIsInstance(stub.describe(), str)
        self.assertEqual(
            agents_mod.AGENT_NAMES,
            ["intake", "enricher", "correlator", "responder", "reporter"],
        )


class TestOrchestratorContract(unittest.TestCase):
    def test_pipeline_stages_complete(self):
        stages = {s.value for s in orch_mod.PipelineStage}
        self.assertEqual(
            stages,
            {"received", "normalized", "enriched", "correlated",
             "scored", "reported", "done", "failed"},
        )
        self.assertEqual(len(orch_mod.STAGE_ORDER), 7)  # excl. FAILED

    def test_valid_transition(self):
        self.assertTrue(orch_mod.is_valid_transition(
            orch_mod.PipelineStage.RECEIVED,
            orch_mod.PipelineStage.NORMALIZED))
        self.assertTrue(orch_mod.is_valid_transition(
            orch_mod.PipelineStage.SCORED,
            orch_mod.PipelineStage.REPORTED))

    def test_invalid_transition(self):
        self.assertFalse(orch_mod.is_valid_transition(
            orch_mod.PipelineStage.RECEIVED,
            orch_mod.PipelineStage.REPORTED))
        self.assertFalse(orch_mod.is_valid_transition(
            orch_mod.PipelineStage.ENRICHED,
            orch_mod.PipelineStage.DONE))

    def test_done_is_terminal(self):
        for stage in orch_mod.PipelineStage:
            self.assertFalse(orch_mod.is_valid_transition(
                orch_mod.PipelineStage.DONE, stage))
            self.assertFalse(orch_mod.is_valid_transition(
                orch_mod.PipelineStage.FAILED, stage))
        self.assertEqual(orch_mod.LLM_STEP_TIMEOUT_S, 20)


class TestFixturesAndApp(unittest.TestCase):
    def test_fixtures_parse(self):
        path = os.path.join(os.path.dirname(__file__),
                            "fixtures", "alerts.json")
        with open(path, encoding="utf-8") as fh:
            alerts = json.load(fh)
        self.assertEqual(len(alerts), 5)
        for alert in alerts:
            self.assertIn("id", alert)
            self.assertIn("source", alert)
            self.assertTrue(alert["text"].strip())
        sources = {a["source"] for a in alerts}
        self.assertEqual(
            sources, {"paste", "firewall", "ids", "edr", "api"})

    def test_create_app_behaviour(self):
        # Route table is plain data and importable without FastAPI.
        self.assertEqual(len(app_mod.ROUTES), 6)
        self.assertIn(("GET", "/health"), [(m, p) for m, p, _ in app_mod.ROUTES])
        if importlib.util.find_spec("fastapi") is None:
            with self.assertRaises(RuntimeError):
                app_mod.create_app()
        else:
            app = app_mod.create_app()
            self.assertTrue(hasattr(app, "routes"))


if __name__ == "__main__":
    unittest.main()
