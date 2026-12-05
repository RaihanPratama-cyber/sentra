"""Data schemas for Sentra — FRAMEWORK SCAFFOLDING ONLY.

These are plain data contracts (field lists, no analysis logic).
They will be converted to Pydantic models and extended during the
sprint (1-7 Dec 2026). No scoring, parsing, or agent logic lives here.
"""

from dataclasses import dataclass, field


@dataclass
class RawAlert:
    """An alert exactly as submitted by the user (untrusted input)."""

    source: str  # e.g. "paste", "api", "file"
    text: str
    received_at: str = ""  # ISO-8601, filled by the API layer
    metadata: dict = field(default_factory=dict)


@dataclass
class Alert:
    """A normalized alert produced by IntakeAgent (sprint)."""

    id: str
    source: str
    text: str
    severity_raw: str = "unknown"  # low | medium | high | critical | unknown
    iocs: list = field(default_factory=list)  # extracted indicators
    text_hash: str = ""  # for deduplication


@dataclass
class Enrichment:
    """Reputation data for one IOC (EnricherAgent, sprint)."""

    ioc: str
    ioc_type: str  # domain | ipv4 | url | hash | email | phone
    reputation: str = "unknown"  # malicious | suspicious | benign | unknown
    source: str = ""  # e.g. "local-blocklist", "cache"
    checked_at: str = ""


@dataclass
class Incident:
    """A group of correlated alerts with a verdict (sprint)."""

    id: str
    alert_ids: list = field(default_factory=list)
    shared_iocs: list = field(default_factory=list)
    risk_score: int = 0  # 0-100, computed by ResponderAgent in sprint
    severity: str = "unknown"
    summary: str = ""
    containment_steps: list = field(default_factory=list)
    confidence: float = 0.0


@dataclass
class TraceStep:
    """One step of one agent, visible in the agent trace."""

    agent: str
    status: str = "ok"  # ok | fallback | error
    evidence: list = field(default_factory=list)
    confidence: float = 0.0
    duration_ms: float = 0.0
    detail: str = ""


@dataclass
class TriageResult:
    """Final result of one triage run (Orchestrator, sprint)."""

    incidents: list = field(default_factory=list)
    trace: list = field(default_factory=list)
    total_ms: float = 0.0
    alerts_processed: int = 0
