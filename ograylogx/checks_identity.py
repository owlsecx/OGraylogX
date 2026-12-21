from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .context import is_group_writable, is_world_readable, is_world_writable, mode_str
from .doc import Doc
from .helpers import host_scope, is_reference, line_of, mask_line, mask_secret, parse_duration_hours, split_hostport, tb

_LDAP_VERIFY_KEYS = ("ldap_tls_verify_certificates", "verify_certificates", "tls_verify_certificates",
                     "ldap_verify_certificates")
_LDAP_TRUSTALL_KEYS = ("trust_all_certificates", "ldap_trust_all_certificates")
_LDAP_STARTTLS_KEYS = ("transport_security", "ldap_start_tls", "start_tls", "use_start_tls",
                       "ldap_use_start_tls", "ldap_transport_security")
_LDAP_PW_KEYS = ("system_user_password", "system_password", "ldap_system_password", "bind_password",
                 "ldap_password", "ldap_bind_password")
_LDAP_DN_KEYS = ("system_user_dn", "system_username", "ldap_system_username", "bind_dn", "ldap_bind_dn",
                 "ldap_system_user_dn")
_OIDC_SECRET_KEYS = ("client_secret", "oidc_client_secret", "oauth_client_secret", "oauth2_client_secret")

def _identity_scan(items: List[Tuple[str, str, int]], d: Doc, has_trusted_proxies: Optional[bool]
                   ) -> List[Dict[str, Any]]:
    """items: (lower-case key path, value-as-string, line). Works for flat conf keys and JSON paths."""
    out: List[Dict[str, Any]] = []
    ldap_ctx = any(("ldap" in k or "active_directory" in k or "server_urls" in k or
                    v.strip().lower() in ("ldap", "active-directory", "active_directory", "ad"))
                   for k, v, _l in items)
    oidc_ctx = any(("oidc" in k or "oauth" in k or "openid" in k or "okta" in k or
                    v.strip().lower() in ("oidc", "okta", "oauth2", "openid", "openid-connect"))
                   for k, v, _l in items)
    starttls = False
    for k, v, _ln in items:
        leaf = k.rsplit(".", 1)[-1]
        if leaf in _LDAP_STARTTLS_KEYS and (v.strip().lower() in ("start_tls", "starttls") or tb(v)):
            starttls = True
    for k, v, ln in items:
        leaf = re.sub(r"\[\d+\]$", "", k.rsplit(".", 1)[-1])
        vl = v.strip().lower()
        if ldap_ctx and leaf in _LDAP_VERIFY_KEYS and tb(v) is False:
            out.append(d.f("OGX-060", leaf + " = " + v, line=ln))
        if ldap_ctx and leaf in _LDAP_TRUSTALL_KEYS and tb(v):
            out.append(d.f("OGX-060", leaf + " = " + v, line=ln))
        if ldap_ctx and re.search(r"(server_urls|ldap_uri|ldap_url|ldap_server|ldap_servers|ldap_host)$", leaf) \
                and "ldap://" in vl and not starttls:
            out.append(d.f("OGX-061", leaf + " = " + v + " (StartTLS off)", line=ln))
        if ldap_ctx and leaf in _LDAP_PW_KEYS and vl and not is_reference(v):
            out.append(d.f("OGX-062", leaf + " = " + mask_secret(v), line=ln))
        if ldap_ctx and leaf in _LDAP_DN_KEYS and not vl:
            out.append(d.f("OGX-063", leaf + " is empty (anonymous bind)", line=ln))
        if oidc_ctx and leaf in _OIDC_SECRET_KEYS and vl and not is_reference(v):
            out.append(d.f("OGX-064", leaf + " = " + mask_secret(v), line=ln))
        if oidc_ctx and re.search(r"(issuer|base_url|discovery|token_url|token_endpoint|jwks|authorization|"
                                  r"userinfo|well_known)[a-z_]*$", leaf) and vl.startswith("http://") \
                and host_scope(split_hostport(vl)[0]) != "loopback":
            out.append(d.f("OGX-065", leaf + " = " + v, line=ln))
        if oidc_ctx and re.search(r"(callback|redirect)[a-z_]*$", leaf) and vl.startswith("http://") \
                and host_scope(split_hostport(vl)[0]) != "loopback":
            out.append(d.f("OGX-067", leaf + " = " + v, line=ln))
        if oidc_ctx and (
                (re.search(r"(skip|disable|insecure|allow_insecure)_?(tls|ssl|cert|token|signature|audience|issuer|"
                           r"verify|verification|validation)", leaf) and tb(v)) or
                (re.search(r"(verify|validate)_?(tls|ssl|certs?|certificates|token|signature|audience|issuer)$",
                           leaf) and tb(v) is False)):
            out.append(d.f("OGX-066", leaf + " = " + v, line=ln))
        if re.search(r"(http_header_auth|trusted_header_auth|header_auth|remote_user_auth)(_enabled|\.enabled)?$",
                     k) and tb(v) and has_trusted_proxies is False:
            out.append(d.f("OGX-068", leaf + " = " + v + " and trusted_proxies unset", line=ln))
    return out

def check_identity_conf(d: Doc) -> List[Dict[str, Any]]:
    if d.kind not in ("server", "yml"):
        return []
    items = [(k.lower(), v, d.lines.get(k, 0)) for k, v in d.data.items()]
    tp = bool((d.get("trusted_proxies") or "").strip())
    return _identity_scan(items, d, tp)

def check_session_conf(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind not in ("server", "yml"):
        return out
    mx = float(CONFIG.get("max_session_hours", 8))
    for k, v in d.data.items():
        if re.search(r"session_?(timeout|ttl|max_?age|lifetime)", k):
            h = parse_duration_hours(v)
            if h is not None and (h > mx or h <= 0):
                out.append(d.f("OGX-101", k + " = " + v + " (" +
                               ("unlimited" if h <= 0 else format(h, ".1f") + " h") + ")", k))
    if tb(d.get("allow_leading_wildcard_searches")):
        out.append(d.f("OGX-103", "allow_leading_wildcard_searches = true", "allow_leading_wildcard_searches"))
    q = d.get("query_time_range_limit")
    if q is not None and q.strip().upper() in ("PT0S", "P0D", "0", ""):
        out.append(d.f("OGX-104", "query_time_range_limit = " + (q.strip() or "<empty>"),
                       "query_time_range_limit"))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — OPS, PERMISSIONS, HYGIENE, VERSION
# ═══════════════════════════════════════════════════════════════

_VERSION_RES: Tuple[Any, ...] = (
    re.compile(r"\"(?:server_version|graylog_version)\"\s*:\s*\"(\d+)\.(\d+)(?:\.(\d+))?", re.I),
    re.compile(r"(?im)^\s*#.*\bgraylog(?:[- ]server)?\s+v?(\d+)\.(\d+)(?:\.(\d+))?"),
    re.compile(r"(?im)^\s*graylog_version\s*[=:]\s*\"?(\d+)\.(\d+)(?:\.(\d+))?"),
    re.compile(r"graylog/graylog(?:-enterprise)?:(\d+)\.(\d+)(?:\.(\d+))?"),
)

def detect_version(text: str) -> Optional[Tuple[int, int, str, int]]:
    for rx in _VERSION_RES:
        m = rx.search(text)
        if m:
            return int(m.group(1)), int(m.group(2)), m.group(0).strip()[:80], line_of(text, m.group(0))
    return None

def check_plugin_dir(d: Doc, plugin_dir: Optional[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not plugin_dir or is_reference(plugin_dir):
        return out
    rp = d.resolve(plugin_dir.strip())
    if not rp.is_dir():
        return out
    if is_world_writable(rp):
        out.append(d.f("OGX-122", "plugin_dir " + d.ctx.display(rp) + " mode " + mode_str(rp), "plugin_dir"))
    elif is_group_writable(rp):
        out.append(d.f("OGX-122", "plugin_dir " + d.ctx.display(rp) + " mode " + mode_str(rp), "plugin_dir",
                       severity="high"))
    try:
        jars = sorted(rp.glob("*.jar"))[:200]
    except OSError:
        jars = []
    for j in jars:
        if is_world_writable(j) or is_group_writable(j):
            out.append(d.f("OGX-123", d.ctx.display(j) + " mode " + mode_str(j), "plugin_dir"))
    return out

def check_ops(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind in ("server", "yml"):
        if tb(d.get("message_journal_enabled")) is False:
            out.append(d.f("OGX-110", "message_journal_enabled = false", "message_journal_enabled"))
        if CONFIG.get("check_perms", True):
            for key, rid, want_dir, bad in (
                    ("message_journal_dir", "OGX-111", True,
                     lambda q: is_world_readable(q) or is_world_writable(q) or is_group_writable(q)),
                    ("node_id_file", "OGX-113", False, lambda q: is_world_writable(q) or is_group_writable(q)),
                    ("data_dir", "OGX-114", True, is_world_writable), ("bin_dir", "OGX-114", True, is_world_writable)):
                v = d.get(key)
                if not v or is_reference(v):
                    continue
                rp = d.resolve(v.strip())
                if (rp.is_dir() if want_dir else rp.is_file()) and bad(rp):
                    out.append(d.f(rid, key + " " + d.ctx.display(rp) + " mode " + mode_str(rp), key))
            out.extend(check_plugin_dir(d, d.get("plugin_dir")))
    ver = detect_version(d.text) if d.text else None
    if ver and ver[0] < int(CONFIG.get("eol_major", 5)):
        out.append(d.f("OGX-112", "Graylog " + str(ver[0]) + "." + str(ver[1]) + " — " + mask_line(ver[2].replace("\"", "")),
                       line=ver[3]))
    return out
