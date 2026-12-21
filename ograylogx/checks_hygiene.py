from __future__ import annotations

import difflib
import re
from typing import Any, Dict, List

from .config import CONFIG
from .context import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .doc import Doc
from .graylog_data import GRAYLOG_KEYS, _SECRET_CONF_KEYS, _SECURITY_KEYS
from .helpers import is_reference, line_of

def _holds_secret(d: Doc) -> List[str]:
    found = []
    if d.kind in ("server", "yml"):
        for k in _SECRET_CONF_KEYS:
            v = d.get(k)
            if v and v.strip() and not is_reference(v):
                found.append(k)
        for k in ("mongodb_uri", "elasticsearch_hosts", "opensearch_hosts"):
            if re.search(r"://[^/@\s]+:[^@\s]+@", d.get(k) or ""):
                found.append(k)
        for k, v in d.data.items():
            if k not in found and re.search(r"(password|secret)$", k) and v.strip() and not is_reference(v):
                found.append(k)
    elif d.text:
        if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", d.text):
            found.append("private key")
        if re.search(r"(?i)\"(password|secret|token|client_secret|access_token|api_token)\"\s*:\s*\"[^\"]{6,}\"",
                     d.text):
            found.append("credential field")
    return found

def check_perms(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or d.kind == "tree" or not d.path.is_file():
        return out
    if file_mode(d.path) is None:
        return out
    sec = _holds_secret(d)
    ms = mode_str(d.path)
    if is_world_writable(d.path) or is_group_writable(d.path):
        out.append(d.f("OGX-121", d.display + " mode " + ms,
                       severity="critical" if is_world_writable(d.path) and d.kind in ("server", "yml") else None))
    if sec and is_world_readable(d.path):
        out.append(d.f("OGX-120", d.display + " mode " + ms + " holds " + ", ".join(sec[:4])))
    elif sec and is_group_readable(d.path) and d.kind not in ("server", "yml"):
        out.append(d.f("OGX-120", d.display + " mode " + ms + " holds " + ", ".join(sec[:4]), severity="medium"))
    elif not sec and is_world_readable(d.path) and d.kind in ("server", "yml"):
        out.append(d.f("OGX-126", d.display + " mode " + ms))
    return out

def check_hygiene(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for k, ln in d.dups:
        out.append(d.f("OGX-141", k + " (also defined earlier)", line=ln))
    if d.kind == "server":
        for k in d.data:
            if k in GRAYLOG_KEYS or k.startswith(("ldap", "oidc", "oauth", "plugin_", "integrations_",
                                                  "elasticsearch_", "opensearch_", "datanode", "transport_")):
                continue
            close = difflib.get_close_matches(k, list(_SECURITY_KEYS), n=1, cutoff=0.82)
            if close and close[0] != k:
                out.append(d.f("OGX-140", k + " → did you mean " + close[0] + "?", k))
    if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", d.text or ""):
        out.append(d.f("OGX-082", "PEM private key block", line=line_of(d.text, "PRIVATE KEY-----")))
    return out
