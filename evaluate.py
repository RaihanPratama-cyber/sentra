"""Synthetic evaluation of Sentra triage. All alerts are fictional.

Run: python3 evaluate.py
Checks that known-bad synthetic alerts score high, benign ones score low,
and correlated alerts merge. This measures the deterministic layer only;
it is not a claim about real-world detection rates.
"""

from src.sentra.orchestrator import Orchestrator
from src.sentra.sample_data import SAMPLE_ALERTS
from src.sentra.schemas import RawAlert

CASES = [
    ("phishing lure", "Your account will be blocked, claim prize at "
     "https://bca-promo-hadiah.xyz/verify", 60),
    ("c2 beacon", "MALWARE C2 beacon to evil-c2.example.net every 60s", 60),
    ("payload download", "powershell downloaded payload from "
     "http://185.220.101.47/payload.bin", 60),
    ("ssh brute force", "DENY src=185.220.101.47 dport=22 count=142 "
     "failed attempts", 35),
    ("benign heartbeat", "heartbeat ok from 10.0.0.8", 0),
    ("benign backup", "nightly backup completed for 192.168.1.20", 0),
]


def main():
    orch = Orchestrator(llm_client=None)
    passed = 0
    for name, text, minimum in CASES:
        result = orch.run_batch([RawAlert(source="eval", text=text)])
        score = result.incidents[0].risk_score if result.incidents else -1
        ok = score >= minimum if minimum else score < 35
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'}  {name}: risk {score}/100 "
              f"(expected {'at least ' + str(minimum) if minimum else 'under 35'})")
    result = orch.run_batch(
        [RawAlert(source=a["source"], text=a["text"]) for a in SAMPLE_ALERTS])
    merged = len(result.incidents) == 4 and result.alerts_processed == 5
    passed += merged
    print(f"{'PASS' if merged else 'FAIL'}  correlation: 5 sample alerts "
          f"became {len(result.incidents)} incidents in {result.total_ms} ms")
    print(f"{passed}/{len(CASES) + 1} synthetic checks passed")


if __name__ == "__main__":
    main()
