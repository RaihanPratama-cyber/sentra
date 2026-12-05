"""Synthetic demo alerts. All names, hosts, and numbers are fictional.

Two alerts deliberately share one public IP so the Correlator visibly merges
them into a single incident during the demo.
"""

SAMPLE_ALERTS = [
    {"source": "paste",
     "text": "Subject: Urgent! Your BCA account will be blocked. Click "
             "https://bca-promo-hadiah.xyz/verify to claim Rp 5.000.000 "
             "prize. Call 081234567890 if link fails."},
    {"source": "firewall",
     "text": "2026-12-05T03:12:44Z DENY src=185.220.101.47 dst=10.0.0.8 "
             "dport=22 proto=TCP flags=SYN count=142 in 60s"},
    {"source": "ids",
     "text": "ET MALWARE Possible C2 beacon: host 10.0.0.8 connected to "
             "evil-c2.example.net:4443 every 60s, JA3 hash "
             "5d41402abc4b2a76b9719d911017c592"},
    {"source": "edr",
     "text": "Process powershell.exe on WS-014 downloaded payload from "
             "http://185.220.101.47/payload.bin sha256 "
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {"source": "api",
     "text": "User login failures: account admin@corp.local, 38 failed "
             "attempts from 203.0.113.9 in 5 minutes, last success from "
             "198.51.100.23"},
]
