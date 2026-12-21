from __future__ import annotations

from typing import Dict, List

from .colours import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "secrets":   "Server Secrets & Root Account",
    "http":      "HTTP / REST / Web Interface & TLS",
    "backend":   "Elasticsearch / OpenSearch Connection",
    "mongo":     "MongoDB Connection",
    "email":     "Email Transport",
    "identity":  "LDAP / Active Directory / OIDC / Header Auth",
    "inputs":    "Inputs (GELF / Beats / Raw / Syslog)",
    "exports":   "Secrets in Exports & Content Packs",
    "pipeline":  "Streams & Processing Pipelines",
    "session":   "Sessions, CORS & Search",
    "ops":       "Reliability, Journal & Version",
    "perms":     "File & Directory Permissions",
    "proxy":     "Reverse Proxy (nginx / Apache)",
    "parser":    "Configuration Hygiene",
}

KINDS: Dict[str, str] = {
    "server":   "Graylog server.conf",
    "yml":      "Graylog graylog.yml",
    "export":   "Graylog JSON export",
    "pipeline": "Pipeline rule source",
    "proxy":    "Reverse-proxy snippet",
    "tree":     "/etc/graylog tree",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
