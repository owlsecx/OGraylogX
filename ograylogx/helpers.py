from __future__ import annotations

import ipaddress
import math
import re
from typing import Any, Dict, Optional, Tuple
from urllib.parse import unquote, urlsplit

from .config import CONFIG

def tb(v: Any) -> Optional[bool]:
    """Tolerant boolean."""
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    s = str(v).strip().strip("\"'").lower()
    if s in ("true", "yes", "on", "1", "enabled", "enable"):
        return True
    if s in ("false", "no", "off", "0", "disabled", "disable", "none"):
        return False
    return None

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "<empty>"
    if len(s) <= 6:
        return "*" * len(s) + " (len " + str(len(s)) + ")"
    return s[:2] + "…" + "*" * 6 + " (len " + str(len(s)) + ")"

def mask_uri(u: str) -> str:
    """Mask the password component of user:pass@host URIs (also comma separated lists)."""
    if CONFIG.get("show_secrets"):
        return u
    return re.sub(r"(://[^:/@\s]*:)([^@\s]+)(@)", lambda m: m.group(1) + "******" + m.group(3), u)

def mask_line(s: str) -> str:
    """Mask obvious secrets inside a free-text snippet."""
    if CONFIG.get("show_secrets"):
        return s
    s = mask_uri(s)
    s = re.sub(r"(?i)((?:password|passwd|secret|token|api_key)\w*\"?\s*[=:]\s*\"?)([^\s\"',;]{3,})",
               lambda m: m.group(1) + mask_secret(m.group(2)), s)
    s = re.sub(r"(?i)((?:bearer|basic|token)\s+)(\S{4,})", lambda m: m.group(1) + mask_secret(m.group(2)), s)
    s = re.sub(r"-----BEGIN ([A-Z ]*)PRIVATE KEY-----.*", "-----BEGIN \\1PRIVATE KEY----- <redacted>", s)
    return s[:160]

def is_reference(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{.*\}\}|vault:|env:|file:)", s))

def entropy_per_char(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum(c / len(s) * math.log2(c / len(s)) for c in freq.values())

def host_scope(h: str) -> str:
    """'any' | 'loopback' | 'private' | 'public' | 'name'."""
    h = (h or "").strip().strip("[]").lower()
    if h in ("", "0.0.0.0", "::", "*", "0"):
        return "any"
    if h in ("localhost", "ip6-localhost") or h.startswith("127."):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "name"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "any"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def split_hostport(v: str) -> Tuple[str, Optional[int]]:
    v = (v or "").strip()
    if "://" in v:
        v = v.split("://", 1)[1]
    v = v.split("/", 1)[0]
    if "@" in v:
        v = v.rsplit("@", 1)[1]
    m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", v)
    if m:
        return m.group(1), int(m.group(2)) if m.group(2) else None
    if v.count(":") == 1:
        h, p = v.split(":")
        return h, int(p) if p.isdigit() else None
    return v, None

def parse_url(u: str) -> Tuple[str, str, Optional[int], str, str]:
    """scheme, host, port, user, password."""
    try:
        sp = urlsplit(u.strip())
        port = sp.port
    except ValueError:
        return "", "", None, "", ""
    return ((sp.scheme or "").lower(), (sp.hostname or ""), port, unquote(sp.username or ""),
            unquote(sp.password or ""))

def line_of(text: str, needle: str, start: int = 0) -> int:
    if not needle:
        return 0
    i = text.find(needle, start)
    return text.count("\n", 0, i) + 1 if i >= 0 else 0

def parse_duration_hours(v: Any) -> Optional[float]:
    """Accept ms integers, ISO-8601 (PT8H, P1D), or 30m / 8h / 1d strings."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v) / 3600000.0
    s = str(v).strip().upper()
    if re.fullmatch(r"-?\d+", s):
        return int(s) / 3600000.0
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", s)
    if m and any(m.groups()):
        d, h, mi, se = (int(x) if x else 0 for x in m.groups())
        return d * 24 + h + mi / 60 + se / 3600
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(MS|S|M|H|D|W)", s)
    if m:
        n = float(m.group(1))
        return n * {"MS": 1 / 3600000, "S": 1 / 3600, "M": 1 / 60, "H": 1, "D": 24, "W": 168}[m.group(2)]
    return None

def unwrap_cp(o: Any) -> Any:
    """Content-pack v1 values are {"@type": "string", "@value": X}; unwrap recursively."""
    if isinstance(o, dict):
        if "@value" in o and set(o) <= {"@type", "@value"}:
            return unwrap_cp(o["@value"])
        return {k: unwrap_cp(v) for k, v in o.items()}
    if isinstance(o, list):
        return [unwrap_cp(x) for x in o]
    return o

def walk_json(o: Any, path: str = "") -> Any:
    """Yield (path, key, value, parent) for every dict entry."""
    if isinstance(o, dict):
        for k, v in o.items():
            p = (path + "." + str(k)) if path else str(k)
            yield p, str(k), v, o
            yield from walk_json(v, p)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            p = path + "[" + str(i) + "]"
            if isinstance(v, (dict, list)):
                yield p, "", v, o
            yield from walk_json(v, p)
