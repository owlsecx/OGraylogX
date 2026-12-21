from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

def parse_properties(text: str) -> Tuple[Dict[str, str], Dict[str, int], List[Tuple[str, int]]]:
    """Java .properties as used by Graylog server.conf (key = value | key: value, backslash continuation)."""
    data: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip() if not buf else raw.lstrip()
        if not buf and (not s or s[0] in "#!"):
            continue
        if not buf:
            start = n
        if s.endswith("\\") and not s.endswith("\\\\"):
            buf += s[:-1]
            continue
        s = buf + s
        buf = ""
        m = re.match(r"^([^=:\s]+)\s*[=:\s]\s*(.*)$", s)
        if not m:
            key, val = s, ""
        else:
            key, val = m.group(1), m.group(2).strip()
        key = key.strip()
        if key in data:
            dups.append((key, start))
        data[key] = val
        lines[key] = start
    return data, lines, dups

def _yaml_scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v

def _yaml_strip_comment(s: str) -> str:
    out, q = [], ""
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()

def parse_yaml_flat(text: str) -> Tuple[Dict[str, str], Dict[str, int], List[Tuple[str, int]]]:
    """Minimal YAML mapping parser; nested keys are flattened with '_' (http: {enable_tls: x} → http_enable_tls).
    Sequences of scalars are joined with ','."""
    data: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    stack: List[Tuple[int, str]] = []
    last_key = ""
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() in ("---", "..."):
            continue
        line = _yaml_strip_comment(raw)
        if not line.strip():
            continue
        ind = len(line) - len(line.lstrip(" "))
        s = line.strip()
        if s.startswith("- "):
            if last_key:
                item = _yaml_scalar(s[2:])
                data[last_key] = (data[last_key] + "," + item) if data.get(last_key) else item
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\"']+)\s*:\s*(.*)$", s)
        if not m:
            continue
        while stack and stack[-1][0] >= ind:
            stack.pop()
        k = _yaml_scalar(m.group(1))
        prefix = "_".join(x[1] for x in stack)
        full = (prefix + "_" + k) if prefix else k
        full = full.replace(".", "_").replace("-", "_")
        val = m.group(2).strip()
        if val in ("", "|", ">"):
            stack.append((ind, k.replace(".", "_").replace("-", "_")))
            last_key = full
            data.setdefault(full, "")
            lines.setdefault(full, n)
            continue
        if full in data and data[full] != "":
            dups.append((full, n))
        if val.startswith("[") and val.endswith("]"):
            val = ",".join(_yaml_scalar(x) for x in val[1:-1].split(",") if x.strip())
        data[full] = _yaml_scalar(val)
        lines[full] = n
        last_key = full
    return data, lines, dups

def classify_text(name: str, text: str) -> Optional[str]:
    low = name.lower()
    head = text[:20000]
    if low.endswith(".json"):
        return "export"
    if low.endswith((".rule", ".pipeline")) or (re.search(r"(?m)^\s*rule\s+\"[^\"]+\"\s*$", head) and
                                                re.search(r"(?m)^\s*then\b", head)):
        return "pipeline"
    if re.search(r"\bproxy_pass\b|\bProxyPass\b|<VirtualHost|\bserver\s*\{", head):
        if re.search(r"graylog|:9000\b|X-Graylog", head, re.I) or "proxy" in low or "graylog" in low:
            return "proxy"
        return None
    if low.endswith((".yml", ".yaml")):
        if re.search(r"graylog|password_secret|mongodb|elasticsearch|http_bind|root_password", head, re.I):
            return "yml"
        return None
    if re.search(r"(?m)^\s*(password_secret|root_password_sha2|is_leader|is_master|mongodb_uri|"
                 r"elasticsearch_hosts|http_bind_address|rest_listen_uri)\s*[=:]", head):
        return "server"
    if low in ("server.conf", "graylog.conf"):
        return "server"
    return None
