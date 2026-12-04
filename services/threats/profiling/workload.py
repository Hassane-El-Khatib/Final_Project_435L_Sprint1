"""Repeatable profiling workload for the Threat Intelligence Service.

Developed by: Abdul Rahman Habbal

Data set: 30,000 generated indicators (IP addresses, domains, file hashes and signatures).
Workload: what an analyst does when an alert fires - check whether specific IPs, domains and
hashes are known indicators, a partial domain search, a severity search, and one record.
"""

import hashlib
import random

from common.base_repository import BaseRepository
from services.threats.models import Threat
from services.threats.repository import ThreatRepository
from tools import profiling

SERVICE = "threats"
REPEAT = 20
SEVERITIES = ["Low", "Medium", "High", "Critical"]


def seed(connection):
    """Insert 30,000 indicators of four types."""
    rows = []
    for n in range(30000):
        kind = n % 4
        if kind == 0:
            threat_type, value = "IP Address", f"172.{n // 65536 % 16 + 16}.{n // 256 % 256}.{n % 256}"
        elif kind == 1:
            threat_type, value = "Domain", f"malicious-site-{n}.example.com"
        elif kind == 2:
            threat_type, value = "File Hash", hashlib.sha256(str(n).encode()).hexdigest()
        else:
            threat_type, value = "Malware Signature", f"Trojan.Generic.{n}"
        rows.append((threat_type, value, "Profiling workload indicator", random.choice(SEVERITIES),
                     random.choice(["AlienVault OTX", "VirusTotal", "URLhaus", "Internal SOC"]), 1))
    connection.executemany("INSERT INTO threats (threat_type, threat_value, description, severity, source, "
                           "added_by) VALUES (?, ?, ?, ?, ?, ?)", rows)


def workload():
    """The requests sent on every pass."""
    known_hash = hashlib.sha256(b"20002").hexdigest()
    return [
        ("exact IP lookup", "GET", "/threats/search?threat_type=IP Address&threat_value=203.0.113.77", "analyst", None),
        ("exact domain lookup", "GET", "/threats/search?threat_type=Domain&threat_value=malicious-site-12345"
         ".example.com", "analyst", None),
        ("exact hash lookup", "GET", f"/threats/search?threat_type=File Hash&threat_value={known_hash}", "admin",
         None),
        ("partial domain search", "GET", "/threats/search?threat_type=Domain&threat_value=site-1234", "analyst", None),
        ("critical from a source", "GET", "/threats/search?severity=Critical&source=urlhaus", "admin", None),
        ("one indicator", "GET", "/threats/2", "auditor", None),
    ]


LINE_TARGETS = [(ThreatRepository, "search_threats"), (BaseRepository, "fetch_all"), (Threat, "from_row")]
MEMORY_TARGETS = [(ThreatRepository, "search_threats")]


if __name__ == "__main__":
    import sys

    profiling.main(sys.modules[__name__])
