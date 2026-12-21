from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, unquote

from .config import CONFIG
from .context import is_group_readable, is_world_readable, mode_str
from .doc import Doc
from .graylog_data import KNOWN_ROOT_HASHES, _COMMON_PASSWORDS, _PLACEHOLDER_SECRETS
from .helpers import entropy_per_char, host_scope, is_reference, mask_secret, mask_uri, parse_url, split_hostport, tb

def secret_quality(v: str) -> Tuple[str, str]:
    """('placeholder'|'empty'|'short'|'weak'|'strong', why)."""
    s = (v or "").strip()
    if not s:
        return "empty", "empty value"
    low = s.lower()
    if low in _PLACEHOLDER_SECRETS or re.fullmatch(r"(change.?me|replace.?me|todo|xxx+|\*+|<.*>)", low):
        return "placeholder", "known placeholder"
    if len(set(s)) <= 2:
        return "placeholder", "single repeated character"
    if len(s) < 16:
        return "short", str(len(s)) + " chars (< 16)"
    ent = entropy_per_char(s)
    if len(s) < int(CONFIG.get("min_secret_length", 64)):
        return "weak", str(len(s)) + " chars (< " + str(CONFIG.get("min_secret_length", 64)) + ")"
    if ent < 3.0 or re.fullmatch(r"(.{1,8})\1+", s):
        return "weak", "low entropy (" + format(ent, ".1f") + " bits/char)"
    return "strong", str(len(s)) + " chars, " + format(ent, ".1f") + " bits/char"

def check_password_secret(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind not in ("server", "yml"):
        return out
    v = d.get("password_secret")
    if v is None or is_reference(v):
        if v is None and d.kind == "server":
            out.append(d.f("OGX-001", "password_secret not defined"))
        return out
    q, why = secret_quality(v)
    ev = "password_secret = " + mask_secret(v) + " — " + why
    rid = {"empty": "OGX-001", "placeholder": "OGX-004", "short": "OGX-002", "weak": "OGX-003",
           "strong": "OGX-145"}[q]
    out.append(d.f(rid, ev, "password_secret"))
    return out

def check_root_account(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind not in ("server", "yml"):
        return out
    h = d.get("root_password_sha2")
    if h is None:
        if d.kind == "server":
            out.append(d.f("OGX-005", "root_password_sha2 not defined"))
    elif not h.strip():
        out.append(d.f("OGX-005", "root_password_sha2 is empty", "root_password_sha2"))
    elif not is_reference(h):
        hh = h.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", hh):
            out.append(d.f("OGX-007", "root_password_sha2 = " + mask_secret(h) + " (not 64 hex chars)",
                           "root_password_sha2"))
        elif hh in KNOWN_ROOT_HASHES:
            pw = KNOWN_ROOT_HASHES[hh]
            shown = pw if CONFIG.get("show_secrets") else mask_secret(pw)
            out.append(d.f("OGX-006", "root_password_sha2 = sha256(" + shown + ") " + hh[:8] + "…",
                           "root_password_sha2"))
        else:
            out.append(d.f("OGX-147", "root_password_sha2 = " + hh[:6] + "…", "root_password_sha2"))
    u = d.get("root_username")
    if (u is None and d.kind == "server") or (u is not None and u.strip() in ("", "admin")):
        out.append(d.f("OGX-008", "root_username = " + (u.strip() if u and u.strip() else "admin (default)"),
                       "root_username"))
    for k in d.data:
        if re.fullmatch(r"(root|admin)_?password", k, re.I) and d.data[k].strip():
            out.append(d.f("OGX-009", k + " = " + mask_secret(d.data[k]), k))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — HTTP / REST / WEB / TLS
# ═══════════════════════════════════════════════════════════════

def _check_key_file(d: Doc, key: str, path_v: str, is_key: bool) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not path_v or is_reference(path_v):
        return out
    rp = d.resolve(path_v)
    if not rp.exists():
        out.append(d.f("OGX-013", key + " = " + path_v + " (missing)", key))
        return out
    if is_key and CONFIG.get("check_perms", True) and (is_world_readable(rp) or is_group_readable(rp)):
        out.append(d.f("OGX-014", key + " " + d.ctx.display(rp) + " mode " + mode_str(rp), key,
                       severity="high" if is_world_readable(rp) else "medium"))
    return out

def check_http(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind not in ("server", "yml"):
        return out
    legacy = d.get("rest_listen_uri") is not None or d.get("web_listen_uri") is not None
    bind = d.get("http_bind_address")
    tls = tb(d.get("http_enable_tls"))
    bind_host = split_hostport(bind)[0] if bind else "127.0.0.1"
    scope = host_scope(bind_host)
    if not legacy:
        if tls:
            cert = (d.get("http_tls_cert_file") or "").strip()
            keyf = (d.get("http_tls_key_file") or "").strip()
            bad = False
            if not cert:
                out.append(d.f("OGX-012", "http_enable_tls = true, http_tls_cert_file unset", "http_enable_tls"))
                bad = True
            else:
                out.extend(_check_key_file(d, "http_tls_cert_file", cert, False))
            if cert and not keyf:
                out.append(d.f("OGX-023", "http_tls_key_file unset", "http_tls_cert_file"))
                bad = True
            elif keyf:
                out.extend(_check_key_file(d, "http_tls_key_file", keyf, True))
            if not bad:
                out.append(d.f("OGX-146", "http_enable_tls = true", "http_enable_tls"))
        elif bind is not None and scope in ("any", "public", "private", "name"):
            out.append(d.f("OGX-010", "http_bind_address = " + bind + ", http_enable_tls = " +
                           str(d.get("http_enable_tls") or "false (default)"), "http_bind_address",
                           severity="high" if scope in ("any", "public") else "medium"))
        elif scope == "loopback":
            out.append(d.f("OGX-146", "bound to " + bind_host + " (TLS expected on the proxy)",
                           "http_bind_address"))
        else:
            out.append(d.f("OGX-011", "http_enable_tls = " + str(d.get("http_enable_tls") or "unset"),
                           "http_enable_tls"))
    for k in ("http_tls_key_password", "rest_tls_key_password", "web_tls_key_password"):
        pw = d.get(k)
        if pw and pw.strip() and not is_reference(pw):
            out.append(d.f("OGX-015", k + " = " + mask_secret(pw), k))
    for k in d.data:
        if re.search(r"(keystore|truststore)_?pass(word)?$", k) and d.data[k].strip() and \
                not is_reference(d.data[k]):
            out.append(d.f("OGX-015", k + " = " + mask_secret(d.data[k]), k))
    for key, rid, tlskey in (("rest_listen_uri", "OGX-016", "rest_enable_tls"),
                             ("web_listen_uri", "OGX-017", "web_enable_tls")):
        u = d.get(key)
        if u and u.strip().lower().startswith("http://") and not tb(d.get(tlskey)):
            h = split_hostport(u)[0]
            out.append(d.f(rid, key + " = " + u.strip(), key,
                           severity="low" if host_scope(h) == "loopback" else None))
        if u and tb(d.get(tlskey)):
            ck = tlskey.replace("enable_tls", "tls_key_file")
            if d.get(ck):
                out.extend(_check_key_file(d, ck, (d.get(ck) or "").strip(), True))
    for key in ("http_publish_uri", "http_external_uri", "rest_transport_uri", "web_endpoint_uri"):
        u = d.get(key)
        if u and u.strip().lower().startswith("http://") and host_scope(split_hostport(u)[0]) != "loopback":
            out.append(d.f("OGX-018", key + " = " + u.strip(), key))
    tp = (d.get("trusted_proxies") or "").strip()
    ext = (d.get("http_external_uri") or "").strip()
    ext_host = split_hostport(ext)[0] if ext else ""
    behind = bool(ext_host and ext_host != bind_host and host_scope(ext_host) != "loopback") or \
        (scope == "loopback" and bind is not None)
    if tp and any(x.strip() in ("0.0.0.0/0", "::/0", "*", "0.0.0.0") for x in tp.split(",")):
        out.append(d.f("OGX-020", "trusted_proxies = " + tp, "trusted_proxies"))
    elif not tp and behind:
        out.append(d.f("OGX-019", "external URI " + (ext or "-") + " / bind " + bind_host +
                       " but trusted_proxies unset", "http_external_uri" if ext else "http_bind_address"))
    for ck in ("http_enable_cors", "rest_enable_cors"):
        if tb(d.get(ck)):
            out.append(d.f("OGX-021", ck + " = true", ck))
    for k in d.data:
        if re.search(r"cors_?(allow(ed)?_?)?origins?$", k) and d.data[k].strip().strip("\"'") == "*":
            out.append(d.f("OGX-102", k + " = *", k))
    prot = d.get("enabled_tls_protocols")
    if prot:
        weak = [p for p in re.split(r"[,\s]+", prot) if re.fullmatch(r"(?i)(tlsv1(\.[01])?|sslv[23])", p.strip())]
        if weak:
            out.append(d.f("OGX-022", "enabled_tls_protocols = " + prot, "enabled_tls_protocols"))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — ES/OS CONNECTION, MONGODB, EMAIL
# ═══════════════════════════════════════════════════════════════

def check_backend(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind not in ("server", "yml"):
        return out
    key = d.key_of("elasticsearch_hosts", "opensearch_hosts")
    hosts = d.get("elasticsearch_hosts", "opensearch_hosts")
    if not hosts:
        return out
    any_http = False
    for h in [x.strip() for x in hosts.split(",") if x.strip()]:
        scheme, host, _port, user, pw = parse_url(h if "://" in h else "http://" + h)
        scope = host_scope(host)
        if scheme == "http" and scope != "loopback":
            any_http = True
            out.append(d.f("OGX-030", key + " → " + mask_uri(h), key))
        if pw:
            crit = scheme == "http" and is_world_readable(d.path) and CONFIG.get("check_perms", True)
            out.append(d.f("OGX-031", key + " → " + mask_uri(h), key, severity="critical" if crit else None))
        elif not user and scope != "loopback":
            out.append(d.f("OGX-033", key + " → " + mask_uri(h) + " (no user)", key))
    if any_http and tb(d.get("elasticsearch_discovery_enabled")):
        out.append(d.f("OGX-032", "elasticsearch_discovery_enabled = true", "elasticsearch_discovery_enabled"))
    return out

def parse_mongo_uri(u: str) -> Dict[str, Any]:
    body = u.split("://", 1)[1] if "://" in u else u
    authority = body.split("/", 1)[0].split("?", 1)[0]
    creds, hosts_s = (authority.rsplit("@", 1) if "@" in authority else ("", authority))
    user, pw = ((creds.split(":", 1) + [""])[:2]) if creds else ("", "")
    query = u.split("?", 1)[1] if "?" in u else ""
    q = {k.lower(): (v[0] if v else "") for k, v in parse_qs(query, keep_blank_values=True).items()}
    return {"user": unquote(user), "password": unquote(pw), "srv": u.startswith("mongodb+srv://"),
            "hosts": [split_hostport(h)[0] for h in hosts_s.split(",") if h], "query": q}

def check_mongo(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind not in ("server", "yml"):
        return out
    u = (d.get("mongodb_uri") or "").strip()
    if not u or is_reference(u) or not u.startswith(("mongodb://", "mongodb+srv://")):
        return out
    m = parse_mongo_uri(u)
    q = m["query"]
    remote = m["srv"] or any(host_scope(h) != "loopback" for h in m["hosts"])
    ev = "mongodb_uri = " + mask_uri(u)
    if m["password"]:
        if is_world_readable(d.path) and CONFIG.get("check_perms", True):
            out.append(d.f("OGX-041", ev + " (file mode " + mode_str(d.path) + ")", "mongodb_uri"))
        else:
            out.append(d.f("OGX-040", ev, "mongodb_uri"))
        pw = m["password"]
        if pw in _COMMON_PASSWORDS or pw.lower() in ("graylog", "mongo", "mongodb", "changeme", "password") \
                or pw.lower() == m["user"].lower():
            out.append(d.f("OGX-045", "MongoDB password for user " + (m["user"] or "?") + " = " + mask_secret(pw),
                           "mongodb_uri"))
    tls_on = bool(tb(q.get("tls")) or tb(q.get("ssl")) or (m["srv"] and tb(q.get("tls", "true")) is not False))
    if remote and not tls_on:
        out.append(d.f("OGX-042", ev + " (hosts: " + ",".join(m["hosts"]) + ")", "mongodb_uri"))
    for opt in ("tlsallowinvalidcertificates", "tlsinsecure", "tlsallowinvalidhostnames",
                "sslinvalidhostnameallowed", "sslallowinvalidcertificates"):
        if tb(q.get(opt)):
            out.append(d.f("OGX-043", opt + "=true in mongodb_uri", "mongodb_uri"))
    if remote and not m["user"]:
        out.append(d.f("OGX-044", ev, "mongodb_uri"))
    return out

def check_email(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind not in ("server", "yml"):
        return out
    pw = d.get("transport_email_auth_password")
    if pw and pw.strip() and not is_reference(pw):
        out.append(d.f("OGX-050", "transport_email_auth_password = " + mask_secret(pw),
                       "transport_email_auth_password"))
    enabled = tb(d.get("transport_email_enabled"))
    if enabled is not False and tb(d.get("transport_email_use_auth")) and not tb(d.get("transport_email_use_tls")) \
            and not tb(d.get("transport_email_use_ssl")):
        out.append(d.f("OGX-051", "use_auth=true, use_tls=" + str(d.get("transport_email_use_tls") or "unset") +
                       ", use_ssl=" + str(d.get("transport_email_use_ssl") or "unset"), "transport_email_use_auth"))
    wu = d.get("transport_email_web_interface_url")
    if wu and wu.strip().lower().startswith("http://"):
        out.append(d.f("OGX-052", "transport_email_web_interface_url = " + wu.strip(),
                       "transport_email_web_interface_url"))
    return out
