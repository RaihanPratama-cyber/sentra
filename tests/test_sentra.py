"""Behavior tests for the Sentra pipeline (stdlib only, no network).

Run from the pack root:  python3 -m unittest discover -s tests -v
"""

import json
import unittest

from src.sentra.agents import (CorrelatorAgent, EnricherAgent, IntakeAgent,
                               ReporterAgent, ResponderAgent, extract_iocs,
                               reputation_of)
from src.sentra.app import triage_payload
from src.sentra.llm import LLMClient
from src.sentra.orchestrator import Orchestrator, serialize_result
from src.sentra.sample_data import SAMPLE_ALERTS
from src.sentra.schemas import Incident, RawAlert


def raw(texts):
    return [RawAlert(source="paste", text=t) for t in texts]


class TestIOCExtraction(unittest.TestCase):
    def test_extracts_url_domain_ip_email_hash_phone(self):
        text = ("Click https://bca-promo-hadiah.xyz/verify from 185.220.101.47 "
                "mail admin@corp.local call 081234567890 hash "
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        kinds = {i["type"] for i in extract_iocs(text)}
        self.assertTrue({"url", "domain", "ipv4", "email", "sha256", "phone"}
                        <= kinds)

    def test_invalid_ip_rejected(self):
        self.assertEqual(extract_iocs("host 999.999.999.999 down"), [])

    def test_sha256_not_double_counted_as_md5(self):
        iocs = extract_iocs("sha256 " + "a" * 64)
        self.assertEqual([i["type"] for i in iocs], ["sha256"])

    def test_dedup_same_ioc(self):
        iocs = extract_iocs("185.220.101.47 and again 185.220.101.47")
        self.assertEqual(len(iocs), 1)


class TestReputation(unittest.TestCase):
    def test_brand_lookalike_malicious(self):
        verdict, _ = reputation_of(
            {"value": "https://bca-promo-hadiah.xyz/verify", "type": "url"})
        self.assertEqual(verdict, "malicious")

    def test_private_ip_benign(self):
        verdict, _ = reputation_of({"value": "10.0.0.8", "type": "ipv4"})
        self.assertEqual(verdict, "benign")

    def test_testnet_ip_suspicious(self):
        verdict, _ = reputation_of({"value": "203.0.113.9", "type": "ipv4"})
        self.assertEqual(verdict, "suspicious")

    def test_suspicious_tld(self):
        verdict, _ = reputation_of({"value": "free-gift.top", "type": "domain"})
        self.assertIn(verdict, ("suspicious", "malicious"))


class TestAgents(unittest.TestCase):
    def test_intake_dedup_and_severity(self):
        result = IntakeAgent().run(raw([
            "MALWARE payload detected", "MALWARE payload detected",
            "heartbeat ok"]))
        self.assertEqual(len(result.payload), 2)
        self.assertEqual(result.payload[0].severity_raw, "high")

    def test_enricher_flags_bad_host(self):
        alerts = IntakeAgent().run(
            raw(["beacon to evil-c2.example.net"])).payload
        result = EnricherAgent().run(alerts)
        self.assertTrue(any(e.reputation in ("malicious", "suspicious")
                            for e in result.payload.values()))

    def test_correlator_merges_shared_public_ip(self):
        alerts = IntakeAgent().run(raw([
            "DENY src=185.220.101.47 dport=22",
            "powershell downloaded payload from http://185.220.101.47/x.bin",
            "unrelated prize at https://example-prize.top/win",
        ])).payload
        incidents = CorrelatorAgent().run(alerts).payload
        self.assertEqual(len(incidents), 2)
        merged = [i for i in incidents if len(i.alert_ids) == 2]
        self.assertEqual(len(merged), 1)
        self.assertIn("185.220.101.47", merged[0].shared_iocs)

    def test_correlator_private_ip_does_not_merge(self):
        alerts = IntakeAgent().run(raw([
            "host 10.0.0.8 login ok", "host 10.0.0.8 backup done"])).payload
        incidents = CorrelatorAgent().run(alerts).payload
        self.assertEqual(len(incidents), 2)

    def test_responder_scores_and_caps(self):
        orch = Orchestrator(llm_client=None)
        result = orch.run_batch(raw([
            "ransomware c2 beacon powershell payload downloaded from "
            "https://evil-c2.example.net/payload.bin"]))
        incident = result.incidents[0]
        self.assertLessEqual(incident.risk_score, 100)
        self.assertGreaterEqual(incident.risk_score, 80)
        self.assertEqual(incident.severity, "critical")
        self.assertTrue(incident.containment_steps)

    def test_benign_alert_low_score(self):
        orch = Orchestrator(llm_client=None)
        result = orch.run_batch(raw(["heartbeat ok from 10.0.0.8"]))
        self.assertLess(result.incidents[0].risk_score, 35)
        self.assertEqual(result.incidents[0].severity, "low")

    def test_reporter_template_without_llm(self):
        orch = Orchestrator(llm_client=None)
        result = orch.run_batch(raw(["DENY src=185.220.101.47 dport=22"]))
        self.assertIn("INC-001", result.incidents[0].summary)
        self.assertIn("/100", result.incidents[0].summary)


class TestPipeline(unittest.TestCase):
    def test_sample_batch_end_to_end(self):
        orch = Orchestrator(llm_client=None)
        result = orch.run_batch(
            [RawAlert(source=a["source"], text=a["text"])
             for a in SAMPLE_ALERTS])
        self.assertEqual(result.alerts_processed, 5)
        # firewall + edr share 185.220.101.47, so 5 alerts become 4 incidents
        self.assertEqual(len(result.incidents), 4)
        self.assertEqual([t.agent for t in result.trace],
                         ["intake", "enricher", "correlator",
                          "responder", "reporter"])
        self.assertTrue(all(t.evidence for t in result.trace))
        top = result.incidents[0]
        self.assertGreaterEqual(top.risk_score, 60)

    def test_empty_input_never_raises(self):
        orch = Orchestrator(llm_client=None)
        result = orch.run_batch([RawAlert(source="paste", text="  ")])
        self.assertEqual(result.alerts_processed, 0)
        self.assertEqual(result.incidents, [])

    def test_serialize_result_json_ready(self):
        orch = Orchestrator(llm_client=None)
        payload = serialize_result(orch.run("DENY src=185.220.101.47"))
        json.dumps(payload)  # must not raise
        self.assertEqual(payload["alerts_processed"], 1)

    def test_store_filled_for_api(self):
        orch = Orchestrator(llm_client=None)
        orch.run("DENY src=185.220.101.47 dport=22")
        self.assertIn("INC-001", orch.store)


class TestLLMFallback(unittest.TestCase):
    def _incident(self):
        inc = Incident(id="INC-001", risk_score=87)
        return inc

    def test_no_key_returns_none(self):
        client = LLMClient(api_key="")
        self.assertIsNone(client.polish("INC-001 risk 87/100", self._incident()))

    def test_network_failure_returns_none(self):
        def boom(*args, **kwargs):
            raise OSError("down")
        client = LLMClient(api_key="test", opener=boom)
        self.assertIsNone(client.polish("INC-001 risk 87/100", self._incident()))

    def test_hallucinated_score_rejected(self):
        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps({"choices": [{"message": {
                    "content": "INC-001 is totally safe, risk 3/100."}}]}
                ).encode()

        client = LLMClient(api_key="test", opener=lambda *a, **k: Resp())
        self.assertIsNone(client.polish("INC-001 risk 87/100", self._incident()))

    def test_valid_polish_accepted(self):
        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps({"choices": [{"message": {
                    "content": "INC-001 needs action now: risk 87/100."}}]}
                ).encode()

        client = LLMClient(api_key="test", opener=lambda *a, **k: Resp())
        self.assertIn("87", client.polish("x", self._incident()))


class TestAPI(unittest.TestCase):
    def test_triage_payload_batch(self):
        status, payload = triage_payload({"alerts": SAMPLE_ALERTS})
        self.assertEqual(status, 200)
        self.assertEqual(payload["alerts_processed"], 5)
        self.assertEqual(len(payload["trace"]), 5)

    def test_triage_payload_rejects_empty(self):
        status, _ = triage_payload({"text": "   "})
        self.assertEqual(status, 400)

    def test_triage_payload_single(self):
        status, payload = triage_payload(
            {"text": "powershell payload from http://185.220.101.47/x.bin"})
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["incidents"]), 1)


if __name__ == "__main__":
    unittest.main()
