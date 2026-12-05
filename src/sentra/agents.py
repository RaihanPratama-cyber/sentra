"""Sentra agents: five deterministic-first agents plus optional LLM polish.

Built during the Zyrelyx sprint window (1 to 7 Dec 2026). Every agent is a
pure function over data and returns an AgentResult even on failure. The
deterministic layer always runs offline; an LLM, when configured, only
rewrites the final report and is validated before use (see llm.py).
"""

import hashlib
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from .schemas import Alert, Enrichment, Incident


@dataclass
class AgentResult:
    """What every agent returns: payload plus trace evidence."""

    agent: str
    status: str = "ok"  # ok | fallback | error
    payload: object = None
    evidence: list = field(default_factory=list)
    confidence: float = 0.0
    detail: str = ""


class BaseAgent(ABC):
    """Abstract base class every Sentra agent implements."""

    @property
    @abstractmethod
    def name(self):
        """Short stable agent name, e.g. "intake"."""

    @abstractmethod
    def run(self, data):
        """Process data, return an AgentResult. Never raise."""

    @abstractmethod
    def describe(self):
        """One-sentence description for docs and the UI trace view."""


AGENT_NAMES = ["intake", "enricher", "correlator", "responder", "reporter"]

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|xyz|top|click|online|site|"
    r"info|biz|local|example|id|co|dev|app|live|buzz|club|fun)\b")
PHONE_RE = re.compile(r"\b(?:\+62|62|0)8\d{7,12}\b")

PRIVATE_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                    "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                    "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                    "172.29.", "172.30.", "172.31.", "127.")
DOC_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.")  # TEST-NET, RFC 5737
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".buzz", ".online", ".site",
                   ".club", ".fun", ".live")
BRANDS = ("bca", "bri", "mandiri", "bni", "dana", "ovo", "gopay", "shopee",
          "tokopedia", "whatsapp", "google", "apple", "paypal", "microsoft")
BAD_HINTS = ("evil", "c2", "payload", "malware", "phish", "promo-hadiah",
             "hadiah", "verify-account", "secure-login", "free-prize")


def extract_iocs(text):
    """Extract indicators of compromise, typed and deduplicated, in order."""
    found, seen = [], set()

    def add(value, kind):
        key = (kind, value.lower())
        if key not in seen:
            seen.add(key)
            found.append({"value": value, "type": kind})

    for m in URL_RE.findall(text):
        add(m.rstrip(".,);"), "url")
    for m in EMAIL_RE.findall(text):
        add(m, "email")
    for m in SHA256_RE.findall(text):
        add(m.lower(), "sha256")
    rest = SHA256_RE.sub(" ", text)
    for m in MD5_RE.findall(rest):
        add(m.lower(), "md5")
    for m in IP_RE.findall(text):
        if all(0 <= int(p) <= 255 for p in m.split(".")):
            add(m, "ipv4")
    for m in DOMAIN_RE.findall(text):
        host = m.lower()
        if not IP_RE.fullmatch(host):
            add(host, "domain")
    for m in PHONE_RE.findall(text):
        add(m, "phone")
    return found


def host_of(url):
    m = re.match(r"https?://([^/:?#]+)", url, re.IGNORECASE)
    return m.group(1).lower() if m else url.lower()


SEVERITY_HINTS = [
    ("critical", ("ransomware", "c2 beacon", "data exfiltration", "breach")),
    ("high", ("malware", "payload", "powershell", "phishing", "blocked",
              "failed attempts", "brute")),
    ("medium", ("deny", "suspicious", "failed login", "scan", "prize")),
    ("low", ("info", "notice", "heartbeat")),
]


class IntakeAgent(BaseAgent):
    """Normalizes raw alerts into one schema and extracts IOCs."""

    @property
    def name(self):
        return "intake"

    def describe(self):
        return "Normalizes raw alerts, extracts IOCs, deduplicates by hash."

    def run(self, raw_alerts):
        alerts, evidence, seen_hashes = [], [], set()
        for i, raw in enumerate(raw_alerts, 1):
            text = re.sub(r"\s+", " ", (raw.text or "")).strip()
            digest = hashlib.sha256(text.lower().encode()).hexdigest()[:16]
            if digest in seen_hashes:
                evidence.append(f"duplicate alert dropped (hash {digest})")
                continue
            seen_hashes.add(digest)
            low = text.lower()
            severity = "unknown"
            for level, hints in SEVERITY_HINTS:
                if any(h in low for h in hints):
                    severity = level
                    break
            alert = Alert(id=f"A-{i:03d}", source=raw.source or "paste",
                          text=text, severity_raw=severity,
                          iocs=extract_iocs(text), text_hash=digest)
            alerts.append(alert)
            evidence.append(
                f"{alert.id}: source={alert.source} severity={severity} "
                f"iocs={len(alert.iocs)}")
        return AgentResult(agent=self.name, payload=alerts, evidence=evidence,
                           confidence=0.95 if alerts else 0.0,
                           detail=f"{len(alerts)} alert(s) normalized")


def reputation_of(ioc):
    """Local, offline reputation heuristics. Returns (verdict, reason)."""
    value, kind = ioc["value"], ioc["type"]
    low = value.lower()
    if kind == "ipv4":
        if low.startswith(PRIVATE_PREFIXES):
            return "benign", "private/internal address"
        if low.startswith(DOC_PREFIXES):
            return "suspicious", "documentation TEST-NET address in alert"
        return "unknown", "public IP, no local verdict"
    host = host_of(value) if kind == "url" else low
    if kind in ("domain", "url"):
        if host.endswith(".local") or host.endswith(".example") or \
                ".example." in host:
            return "suspicious", "reserved/example domain used as live host"
        if any(h in host for h in BAD_HINTS):
            return "malicious", f"host contains known-bad hint in {host}"
        if any(b in host for b in BRANDS) and "-" in host:
            return "malicious", f"brand lookalike host {host}"
        if host.endswith(SUSPICIOUS_TLDS):
            return "suspicious", f"high-abuse TLD on {host}"
        return "unknown", "no local verdict"
    if kind in ("sha256", "md5"):
        return "unknown", "file hash, needs threat-intel lookup"
    if kind == "email":
        domain = low.split("@")[-1]
        if domain.endswith((".local", ".example")):
            return "suspicious", "internal-looking sender domain"
        return "unknown", "no local verdict"
    return "unknown", "no local verdict"


class EnricherAgent(BaseAgent):
    """Adds offline reputation verdicts to every IOC."""

    @property
    def name(self):
        return "enricher"

    def describe(self):
        return "Scores IOC reputation with local heuristics, no network needed."

    def run(self, alerts):
        enrichments, evidence = {}, []
        for alert in alerts:
            for ioc in alert.iocs:
                key = ioc["value"].lower()
                if key in enrichments:
                    continue
                verdict, reason = reputation_of(ioc)
                enrichments[key] = Enrichment(
                    ioc=ioc["value"], ioc_type=ioc["type"],
                    reputation=verdict, source="local-heuristics")
                if verdict in ("malicious", "suspicious"):
                    evidence.append(f"{ioc['value']}: {verdict} ({reason})")
        if not evidence:
            evidence.append("no IOC flagged by local heuristics")
        flagged = sum(1 for e in enrichments.values()
                      if e.reputation in ("malicious", "suspicious"))
        return AgentResult(
            agent=self.name, payload=enrichments, evidence=evidence,
            confidence=0.85,
            detail=f"{len(enrichments)} IOC(s) enriched, {flagged} flagged")


class CorrelatorAgent(BaseAgent):
    """Groups alerts that share IOCs into incidents (union-find)."""

    @property
    def name(self):
        return "correlator"

    def describe(self):
        return "Links alerts sharing infrastructure into single incidents."

    def run(self, alerts):
        parent = list(range(len(alerts)))

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(a, b):
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[rb] = ra

        # Private and documentation IPs are weak links: many unrelated
        # alerts mention them, so they never merge incidents on their own.
        owners = {}
        for idx, alert in enumerate(alerts):
            for ioc in alert.iocs:
                value = ioc["value"].lower()
                if ioc["type"] == "ipv4" and value.startswith(
                        PRIVATE_PREFIXES + DOC_PREFIXES):
                    continue
                if ioc["type"] == "domain" and any(
                        o["type"] == "url" and host_of(o["value"]) == value
                        for o in alert.iocs):
                    continue
                key = host_of(value) if ioc["type"] == "url" else value
                if key in owners:
                    union(idx, owners[key])
                else:
                    owners[key] = idx

        groups = {}
        for idx in range(len(alerts)):
            groups.setdefault(find(idx), []).append(idx)

        incidents, evidence = [], []
        for n, members in enumerate(
                sorted(groups.values(), key=lambda g: g[0]), 1):
            member_alerts = [alerts[i] for i in members]
            counts = {}
            for a in member_alerts:
                keys = {host_of(ioc["value"]) if ioc["type"] == "url"
                        else ioc["value"].lower() for ioc in a.iocs}
                for key in keys:
                    counts[key] = counts.get(key, 0) + 1
            shared = sorted(k for k, c in counts.items() if c > 1)
            incidents.append(Incident(
                id=f"INC-{n:03d}",
                alert_ids=[a.id for a in member_alerts],
                shared_iocs=shared))
            evidence.append(
                f"INC-{n:03d}: alerts {[a.id for a in member_alerts]}"
                + (f" share {shared}" if shared else " (single alert)"))
        return AgentResult(
            agent=self.name, payload=incidents, evidence=evidence,
            confidence=0.9,
            detail=f"{len(alerts)} alert(s) grouped into "
                   f"{len(incidents)} incident(s)")


SIGNAL_RULES = [
    ("powershell", 14, "PowerShell execution in alert"),
    ("payload", 14, "payload download or execution"),
    ("c2", 16, "command-and-control indicator"),
    ("beacon", 12, "periodic beaconing pattern"),
    ("ransomware", 24, "ransomware indicator"),
    ("prize", 9, "prize or giveaway lure"),
    ("hadiah", 9, "prize lure (Indonesian)"),
    ("will be blocked", 9, "account-block threat lure"),
    ("failed attempts", 12, "repeated authentication failures"),
    ("failed login", 9, "failed login pattern"),
    ("deny", 5, "firewall deny event"),
    ("dport=22", 7, "SSH port targeted"),
    ("count=", 5, "high event count in window"),
    ("sha256", 6, "file hash present for investigation"),
    ("downloaded", 10, "file download observed"),
]

SEVERITY_BASE = {"critical": 35, "high": 22, "medium": 12, "low": 4,
                 "unknown": 8}

CONTAINMENT = [
    (("powershell", "payload", "downloaded"),
     "Isolate the affected host from the network and snapshot it for forensics."),
    (("c2", "beacon"),
     "Block the C2 destination at the firewall and hunt for other hosts contacting it."),
    (("prize", "hadiah", "will be blocked", "phishing"),
     "Warn the targeted users, do not click the link, and report the sender."),
    (("failed attempts", "failed login", "dport=22"),
     "Rate-limit or block the source IP and enforce MFA on targeted accounts."),
    (("ransomware",),
     "Disconnect affected systems immediately and start the incident response plan."),
]


class ResponderAgent(BaseAgent):
    """Scores incident risk 0 to 100 and proposes containment steps."""

    @property
    def name(self):
        return "responder"

    def describe(self):
        return "Scores risk from evidence and proposes concrete containment."

    def run(self, data):
        incidents, alerts, enrichments = data
        by_id = {a.id: a for a in alerts}
        evidence = []
        for incident in incidents:
            members = [by_id[i] for i in incident.alert_ids]
            text = " ".join(a.text.lower() for a in members)
            score = max(SEVERITY_BASE.get(a.severity_raw, 10) for a in members)
            reasons = [f"base severity score {score}"]
            for needle, points, label in SIGNAL_RULES:
                if needle in text:
                    score += points
                    reasons.append(f"+{points} {label}")
            seen_iocs = set()
            for a in members:
                for ioc in a.iocs:
                    key = ioc["value"].lower()
                    host_key = host_of(key) if ioc["type"] == "url" else key
                    if host_key in seen_iocs:
                        continue  # URL and its domain are one indicator
                    seen_iocs.add(host_key)
                    enr = enrichments.get(key)
                    if enr and enr.reputation == "malicious":
                        score += 18
                        reasons.append(f"+18 malicious IOC {ioc['value']}")
                    elif enr and enr.reputation == "suspicious":
                        score += 8
                        reasons.append(f"+8 suspicious IOC {ioc['value']}")
            if len(members) > 1:
                score += 8
                reasons.append("+8 multiple correlated alerts")
            incident.risk_score = max(0, min(100, score))
            incident.severity = (
                "critical" if incident.risk_score >= 80 else
                "high" if incident.risk_score >= 60 else
                "medium" if incident.risk_score >= 35 else "low")
            incident.confidence = round(
                min(0.97, 0.55 + 0.05 * len(reasons)), 2)
            steps = [step for needles, step in CONTAINMENT
                     if any(n in text for n in needles)]
            if not steps:
                steps = ["Monitor the involved indicators and keep the "
                         "alert for correlation with future events."]
            incident.containment_steps = steps
            evidence.append(
                f"{incident.id}: risk {incident.risk_score}/100 "
                f"({incident.severity}), {'; '.join(reasons)}")
        return AgentResult(agent=self.name, payload=incidents,
                           evidence=evidence, confidence=0.88,
                           detail=f"{len(incidents)} incident(s) scored")


class ReporterAgent(BaseAgent):
    """Writes the human-readable incident summary, LLM optional."""

    def __init__(self, llm_client=None):
        self.llm_client = llm_client

    @property
    def name(self):
        return "reporter"

    def describe(self):
        return "Writes the incident report with evidence and confidence."

    @staticmethod
    def _template(incident, members):
        shared = (f" Shared indicators: {', '.join(incident.shared_iocs)}."
                  if incident.shared_iocs else "")
        return (
            f"{incident.id} groups {len(members)} alert(s) "
            f"({', '.join(incident.alert_ids)}) at "
            f"{incident.severity} severity, risk {incident.risk_score}/100, "
            f"confidence {incident.confidence:.0%}.{shared} "
            f"First action: {incident.containment_steps[0]}")

    def run(self, data):
        incidents, alerts = data
        by_id = {a.id: a for a in alerts}
        evidence, used_llm = [], False
        for incident in incidents:
            members = [by_id[i] for i in incident.alert_ids]
            summary = self._template(incident, members)
            if self.llm_client is not None:
                polished = self.llm_client.polish(summary, incident)
                if polished:
                    summary, used_llm = polished, True
            incident.summary = summary
            evidence.append(f"{incident.id}: report written "
                            f"({'LLM polished' if used_llm else 'template'})")
        status = "ok" if (used_llm or self.llm_client is None) else "fallback"
        return AgentResult(
            agent=self.name, status=status, payload=incidents,
            evidence=evidence, confidence=0.9,
            detail="LLM-polished report" if used_llm
                   else "deterministic template report (no LLM needed)")
