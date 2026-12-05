"""Orchestrator: explicit state machine running the five Sentra agents.

State machine (one direction, no jumps):
    RECEIVED -> NORMALIZED -> ENRICHED -> CORRELATED
             -> SCORED -> REPORTED -> DONE
Any stage may go to FAILED instead. DONE and FAILED are terminal.
Every agent step is timed and recorded in the trace, including fallbacks,
so judges can inspect how each verdict was reached.
"""

import time
from abc import ABC, abstractmethod
from dataclasses import asdict
from enum import Enum

from .agents import (CorrelatorAgent, EnricherAgent, IntakeAgent,
                     ReporterAgent, ResponderAgent)
from .llm import LLMClient
from .schemas import RawAlert, TraceStep, TriageResult


class PipelineStage(Enum):
    RECEIVED = "received"
    NORMALIZED = "normalized"
    ENRICHED = "enriched"
    CORRELATED = "correlated"
    SCORED = "scored"
    REPORTED = "reported"
    DONE = "done"
    FAILED = "failed"


ALLOWED_TRANSITIONS = {
    PipelineStage.RECEIVED: {PipelineStage.NORMALIZED, PipelineStage.FAILED},
    PipelineStage.NORMALIZED: {PipelineStage.ENRICHED, PipelineStage.FAILED},
    PipelineStage.ENRICHED: {PipelineStage.CORRELATED, PipelineStage.FAILED},
    PipelineStage.CORRELATED: {PipelineStage.SCORED, PipelineStage.FAILED},
    PipelineStage.SCORED: {PipelineStage.REPORTED, PipelineStage.FAILED},
    PipelineStage.REPORTED: {PipelineStage.DONE, PipelineStage.FAILED},
    PipelineStage.DONE: set(),
    PipelineStage.FAILED: set(),
}

STAGE_ORDER = [
    PipelineStage.RECEIVED,
    PipelineStage.NORMALIZED,
    PipelineStage.ENRICHED,
    PipelineStage.CORRELATED,
    PipelineStage.SCORED,
    PipelineStage.REPORTED,
    PipelineStage.DONE,
]

LLM_STEP_TIMEOUT_S = 20


def is_valid_transition(from_stage, to_stage):
    """Framework contract check: is this stage jump allowed?"""
    return to_stage in ALLOWED_TRANSITIONS.get(from_stage, set())


class BaseOrchestrator(ABC):
    """Abstract orchestrator: runs the pipeline for raw alerts."""

    @abstractmethod
    def run(self, raw_alert):
        """Execute the pipeline, return a TriageResult. Never raise."""


class Orchestrator(BaseOrchestrator):
    """Runs Intake, Enricher, Correlator, Responder, Reporter in order."""

    def __init__(self, llm_client="from_env"):
        if llm_client == "from_env":
            llm_client = LLMClient.from_env()
        self.intake = IntakeAgent()
        self.enricher = EnricherAgent()
        self.correlator = CorrelatorAgent()
        self.responder = ResponderAgent()
        self.reporter = ReporterAgent(llm_client=llm_client)
        self.store = {}  # incident id -> serialized incident, for the API

    def _step(self, trace, agent, fn, arg):
        start = time.perf_counter()
        try:
            result = fn(arg)
        except Exception as exc:  # an agent must never crash the pipeline
            from .agents import AgentResult
            result = AgentResult(agent=agent.name, status="error",
                                 payload=None, evidence=[f"error: {exc}"],
                                 confidence=0.0, detail="agent raised")
        trace.append(TraceStep(
            agent=agent.name, status=result.status,
            evidence=result.evidence, confidence=result.confidence,
            duration_ms=round((time.perf_counter() - start) * 1000, 2),
            detail=result.detail))
        return result

    def run_batch(self, raw_alerts):
        """Triage a list of RawAlert. Returns a TriageResult, never raises."""
        started = time.perf_counter()
        trace = []
        stage = PipelineStage.RECEIVED

        def advance(next_stage):
            nonlocal stage
            assert is_valid_transition(stage, next_stage), \
                f"invalid transition {stage} -> {next_stage}"
            stage = next_stage

        raw_alerts = [r for r in raw_alerts if (r.text or "").strip()]
        intake = self._step(trace, self.intake, self.intake.run, raw_alerts)
        alerts = intake.payload or []
        advance(PipelineStage.NORMALIZED)

        enrich = self._step(trace, self.enricher, self.enricher.run, alerts)
        enrichments = enrich.payload or {}
        advance(PipelineStage.ENRICHED)

        corr = self._step(trace, self.correlator, self.correlator.run, alerts)
        incidents = corr.payload or []
        advance(PipelineStage.CORRELATED)

        self._step(trace, self.responder, self.responder.run,
                   (incidents, alerts, enrichments))
        advance(PipelineStage.SCORED)

        self._step(trace, self.reporter, self.reporter.run,
                   (incidents, alerts))
        advance(PipelineStage.REPORTED)
        advance(PipelineStage.DONE)

        incidents.sort(key=lambda i: -i.risk_score)
        result = TriageResult(
            incidents=incidents, trace=trace,
            total_ms=round((time.perf_counter() - started) * 1000, 2),
            alerts_processed=len(alerts))
        for incident in incidents:
            self.store[incident.id] = serialize_incident(incident)
        return result

    def run(self, raw_alert):
        """Triage one raw alert (dict or RawAlert)."""
        if isinstance(raw_alert, str):
            raw_alert = RawAlert(source="paste", text=raw_alert)
        if isinstance(raw_alert, dict):
            raw_alert = RawAlert(source=raw_alert.get("source", "paste"),
                                 text=raw_alert.get("text", ""))
        return self.run_batch([raw_alert])


def serialize_incident(incident):
    return asdict(incident)


def serialize_result(result):
    """JSON-ready dict for the API and the UI."""
    return {
        "alerts_processed": result.alerts_processed,
        "total_ms": result.total_ms,
        "incidents": [serialize_incident(i) for i in result.incidents],
        "trace": [asdict(t) for t in result.trace],
    }
