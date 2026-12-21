from __future__ import annotations

import re
from typing import Any, Dict, List, Set, Tuple

from .checks_identity import _identity_scan
from .config import CONFIG
from .doc import Doc
from .graylog_data import _AUTH_FAIL_RE, _INPUT_KIND
from .helpers import host_scope, is_reference, line_of, mask_line, mask_secret, parse_duration_hours, tb, walk_json

def input_kind(t: str) -> str:
    tl = (t or "").lower().replace("_", "")
    for needle, kind in _INPUT_KIND:
        if needle in tl:
            return kind
    return "other"

def _is_input(v: Any) -> bool:
    return isinstance(v, dict) and isinstance(v.get("configuration"), dict) and \
        isinstance(v.get("type"), str) and "input" in v["type"].lower()

def find_inputs(o: Any) -> List[Dict[str, Any]]:
    res: List[Dict[str, Any]] = [o] if _is_input(o) else []
    for _p, _k, v, _parent in walk_json(o):
        if _is_input(v):
            res.append(v)
    seen: Set[int] = set()
    uniq = []
    for x in res:
        if id(x) not in seen:
            seen.add(id(x))
            uniq.append(x)
    return uniq

def check_inputs(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind != "export" or d.json is None:
        return out
    max_mb = float(CONFIG.get("max_message_size_mb", 100))
    for inp in find_inputs(d.json):
        cfg = inp["configuration"]
        title = str(inp.get("title") or inp.get("name") or "?")
        kind = input_kind(inp["type"])
        bind = str(cfg.get("bind_address", "0.0.0.0"))
        port = cfg.get("port", "?")
        scope = host_scope(bind)
        exposed = scope in ("any", "public")
        tls = bool(tb(cfg.get("tls_enable")))
        ln = line_of(d.text, title) if title != "?" else line_of(d.text, inp["type"])
        tag = "'" + title + "' " + kind + " " + bind + ":" + str(port)
        if kind == "gelf-udp" and exposed:
            out.append(d.f("OGX-070", tag, line=ln, severity="medium" if scope == "public" else None))
        elif kind in ("gelf-tcp", "gelf-http") and exposed and not tls:
            out.append(d.f("OGX-071", tag + " tls_enable=false", line=ln))
        elif kind == "beats" and not tls:
            out.append(d.f("OGX-072", tag + " tls_enable=false", line=ln, severity="medium" if exposed else "low"))
        elif kind in ("raw-tcp", "raw-http") and not tls:
            out.append(d.f("OGX-073", tag, line=ln, severity="medium" if exposed else None))
        elif kind == "raw-udp" and exposed:
            out.append(d.f("OGX-073", tag + " (UDP)", line=ln, severity="info"))
        elif kind in ("syslog-udp", "syslog-tcp", "cef") and exposed and not tls:
            out.append(d.f("OGX-074", tag, line=ln))
        if tls:
            ca = str(cfg.get("tls_client_auth", "disabled")).lower()
            if ca in ("disabled", "optional", "false", "none", ""):
                out.append(d.f("OGX-075", tag + " tls_client_auth=" + ca, line=ln))
            if not str(cfg.get("tls_cert_file", "") or "").strip():
                out.append(d.f("OGX-079", tag + " tls_cert_file empty", line=ln))
        kp = cfg.get("tls_key_password")
        if isinstance(kp, str) and kp.strip() and not is_reference(kp):
            out.append(d.f("OGX-076", tag + " tls_key_password = " + mask_secret(kp), line=ln))
        if tb(cfg.get("enable_cors")) and kind in ("gelf-http", "raw-http"):
            out.append(d.f("OGX-077", tag + " enable_cors=true", line=ln))
        try:
            mms = float(cfg.get("max_message_size", 0) or 0)
        except (TypeError, ValueError):
            mms = 0.0
        if mms > max_mb * 1024 * 1024:
            out.append(d.f("OGX-078", tag + " max_message_size=" + str(int(mms)), line=ln))
    return out

_TOKEN_KEY_RE = re.compile(r"^(token|api_?token|access_?token|auth_?token|bearer|x[-_]graylog[-_]token|"
                           r"api_?key|session_?token)$", re.I)
_PW_KEY_RE = re.compile(r"^(password|passwd|secret|client_secret|system_user_password|system_password|"
                        r"secret_key|aws_secret_access_key|private_key_password|smtp_password|bind_password)$", re.I)

def check_export_secrets(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind != "export" or d.json is None:
        return out
    for path, k, v, _parent in walk_json(d.json):
        if not isinstance(v, str) or not v.strip() or is_reference(v):
            continue
        sv = v.strip()
        ln = line_of(d.text, "\"" + k + "\"")
        if _TOKEN_KEY_RE.match(k) and len(sv) >= 16 and not re.fullmatch(r"[*x.]+", sv, re.I):
            out.append(d.f("OGX-080", path + " = " + mask_secret(sv), line=ln))
        elif _PW_KEY_RE.match(k) and len(sv) >= 4 and not re.fullmatch(r"[*x.•]+", sv, re.I) and \
                sv.lower() not in ("<redacted>", "redacted", "null"):
            out.append(d.f("OGX-081", path + " = " + mask_secret(sv), line=ln))
        elif re.fullmatch(r"(session_?id|sessionid|authentication_?cookie|cookie)", k, re.I) and len(sv) >= 16:
            out.append(d.f("OGX-083", path + " = " + mask_secret(sv), line=ln))
        elif re.fullmatch(r"(authorization|header|headers)", k, re.I) and \
                re.search(r"(?i)(bearer|basic|token)\s+\S{8,}", sv):
            out.append(d.f("OGX-080", path + " = " + mask_line(sv), line=ln))
    return out

def check_export_identity(d: Doc) -> List[Dict[str, Any]]:
    if d.kind != "export" or d.json is None:
        return []
    items: List[Tuple[str, str, int]] = []
    for path, k, v, _parent in walk_json(d.json):
        ln = line_of(d.text, "\"" + k + "\"")
        if isinstance(v, bool):
            items.append((path.lower().replace("-", "_"), "true" if v else "false", ln))
        elif isinstance(v, (str, int, float)):
            items.append((path.lower().replace("-", "_"), str(v), ln))
        elif isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            items.append((path.lower().replace("-", "_"), ",".join(v), ln))
    # plaintext secrets inside exports are reported once, by the generic OGX-081 check
    res = _identity_scan(items, d, None)
    generic = {g["evidence"].split(" = ")[0].rsplit(".", 1)[-1] for g in check_export_secrets(d)}
    return [f for f in res if not (f["rule"] in ("OGX-062", "OGX-064") and
                                   f["evidence"].split(" = ")[0] in generic)]

def check_streams(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind != "export" or d.json is None:
        return out
    for _p, _k, v, _parent in walk_json({"root": d.json}):
        if not (isinstance(v, dict) and isinstance(v.get("rules"), list) and
                ("title" in v or "matching_type" in v or "index_set_id" in v) and "source" not in v):
            continue
        title = str(v.get("title", "?"))
        discard = bool(re.search(r"(drop|discard|noise|ignore|trash|blackhole|junk|null)", title, re.I))
        for r in v["rules"]:
            if not isinstance(r, dict):
                continue
            val = str(r.get("value", "")) + " " + str(r.get("field", "")) + " " + str(r.get("description", ""))
            if _AUTH_FAIL_RE.search(val) and (tb(r.get("inverted")) or discard):
                how = " (inverted)" if tb(r.get("inverted")) else " (discard stream)"
                out.append(d.f("OGX-090", "stream '" + title + "' rule " + str(r.get("field", "")) + " ~ " +
                               str(r.get("value", ""))[:60] + how,
                               line=line_of(d.text, str(r.get("value", "")) or title)))
    return out

def check_users(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind != "export" or d.json is None:
        return out
    mx = float(CONFIG.get("max_session_hours", 8))
    for _p, _k, v, _parent in walk_json({"root": d.json}):
        if not (isinstance(v, dict) and "username" in v and
                ("roles" in v or "permissions" in v or "session_timeout_ms" in v)):
            continue
        u = str(v.get("username"))
        ln = line_of(d.text, "\"" + u + "\"")
        if "session_timeout_ms" not in v:
            out.append(d.f("OGX-100", "user '" + u + "' has no session_timeout_ms", line=ln))
            continue
        h = parse_duration_hours(v.get("session_timeout_ms"))
        if tb(v.get("session_timeout_never")) or (h is not None and (h > mx or h <= 0)):
            desc = "never expires" if (h is None or h <= 0 or tb(v.get("session_timeout_never"))) \
                else format(h, ".1f") + " h"
            out.append(d.f("OGX-101", "user '" + u + "' session " + desc, line=ln))
    return out
