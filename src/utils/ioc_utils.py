"""Shared IOC defanging and offline threat-intelligence enrichment helpers."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Optional

from dotenv import load_dotenv

load_dotenv()

DEFAULT_OFFLINE_INTEL_PATH = Path(
    os.getenv("SENTINELTRACE_OFFLINE_INTEL_PATH", "data/threat_intel_offline.json")
)


def defang_url(url: str) -> str:
    """Defang an HTTP/HTTPS URL into hxxp:// or hxxps:// with bracketed dots in the host."""
    defanged = re.sub(r"^https://", "hxxps://", url.strip(), flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    match = re.match(r"^(hxxps?://)([^/:]+)(.*)$", defanged, flags=re.IGNORECASE)
    if match:
        scheme, host, rest = match.groups()
        return f"{scheme}{host.replace('.', '[.]')}{rest}"
    return defanged.replace(".", "[.]")


def defang_indicator(value: str) -> str:
    """Defang an IP address, domain, or URL safely for reporting."""
    lower = value.strip().lower()
    if lower.startswith(("http://", "https://", "hxxp://", "hxxps://")):
        return defang_url(value)
    return value.strip().replace(".", "[.]")


def load_offline_threat_intel(intel_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Load the deterministic offline threat-intelligence JSON database."""
    target = Path(intel_path) if intel_path else DEFAULT_OFFLINE_INTEL_PATH
    if not target.exists():
        return {"ips": {}, "domains": {}, "hashes": {}}
    with target.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {
        "ips": data.get("ips", {}),
        "domains": data.get("domains", {}),
        "hashes": data.get("hashes", {}),
    }


def lookup_ioc(
    indicator: str,
    ioc_type: str,
    intel: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Look up an IP, domain, or SHA-256 hash in the offline threat-intel store."""
    db = intel if intel is not None else load_offline_threat_intel()
    key = indicator.strip().lower()

    if ioc_type == "ip":
        return db.get("ips", {}).get(key)
    if ioc_type == "hash":
        return db.get("hashes", {}).get(key)
    if ioc_type == "domain":
        domains = db.get("domains", {})
        if key in domains:
            return domains[key]
        # Check parent domains (e.g., sub.exfil.telemetry-sync.example -> telemetry-sync.example)
        parts = key.split(".")
        for i in range(1, len(parts) - 1):
            candidate = ".".join(parts[i:])
            if candidate in domains:
                return domains[candidate]
    return None

