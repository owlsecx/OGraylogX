from __future__ import annotations

import re
from typing import Any, Dict, List, Set, Tuple

from .doc import Doc
from .helpers import host_scope, line_of, parse_url

def _strip_hash_comments(text: str) -> str:
    return "\n".join(re.sub(r"(^|\s)#.*$", "", ln) for ln in text.splitlines())

def nginx_servers(text: str) -> List[Tuple[str, int]]:
    """Return (body, start line) of each `server { ... }` block (brace matching)."""
    res = []
    for m in re.finditer(r"(?<![\w.])server\s*\{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        res.append((text[m.end():i - 1], text.count("\n", 0, m.start()) + 1))
    return res or [(text, 1)]

def apache_vhosts(text: str) -> List[Tuple[str, str, int]]:
    res = []
    for m in re.finditer(r"<VirtualHost\s+([^>]*)>(.*?)</VirtualHost>", text, re.S | re.I):
        res.append((m.group(1), m.group(2), text.count("\n", 0, m.start()) + 1))
    return res or [("", text, 1)]

_LEGACY_PROTO_RE = re.compile(r"(?<![\w.+-])(TLSv1|TLSv1\.1|SSLv3|SSLv2)(?![.\d])")

def check_nginx(d: Doc, t: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    glob_proto = re.search(r"(?m)^\s*ssl_protocols\s+([^;]+);", t)
    for body, ln in nginx_servers(t):
        if "proxy_pass" not in body:
            continue
        listens = re.findall(r"(?m)^\s*listen\s+([^;]+);", body)
        ssl = any(re.search(r"\bssl\b|(^|:)443\b", x) for x in listens) or \
            bool(re.search(r"(?m)^\s*ssl\s+on\s*;", body))
        redirect = bool(re.search(r"return\s+30[178]\s+https://|rewrite\s+.*https://", body))
        if not ssl and not redirect:
            out.append(d.f("OGX-130", "server listen " + (", ".join(x.strip() for x in listens) or "80 (default)") +
                           " proxies without TLS", line=ln))
        pm = re.search(r"(?m)^\s*ssl_protocols\s+([^;]+);", body) or glob_proto
        if ssl and pm and _LEGACY_PROTO_RE.search(pm.group(1)):
            out.append(d.f("OGX-131", "ssl_protocols " + pm.group(1).strip(), line=ln))
        if not re.search(r"X-Graylog-Server-URL", body, re.I) or \
                not re.search(r"X-Forwarded-For|X-Real-IP", body, re.I):
            out.append(d.f("OGX-132", "missing X-Graylog-Server-URL / X-Forwarded-For", line=ln))
        for pp in re.findall(r"proxy_pass\s+([^;\s]+)\s*;", body):
            sc, host, _p, _u, _pw = parse_url(pp)
            if sc == "https" and not re.search(r"proxy_ssl_verify\s+on", body + t):
                out.append(d.f("OGX-133", "proxy_pass " + pp + " (proxy_ssl_verify off)", line=ln))
            if sc == "http" and host and host_scope(host) != "loopback" and "." in host + ":" and \
                    not re.search(r"(?m)^\s*upstream\s+" + re.escape(host) + r"\b", t):
                out.append(d.f("OGX-138", "proxy_pass " + pp, line=ln))
        if re.search(r"add_header\s+Access-Control-Allow-Origin\s+[\"']?\*", body, re.I):
            out.append(d.f("OGX-134", "add_header Access-Control-Allow-Origin *", line=ln))
        if ssl and not re.search(r"Strict-Transport-Security", body + t, re.I):
            out.append(d.f("OGX-135", "no Strict-Transport-Security header", line=ln))
    if re.search(r"(?m)^\s*server_tokens\s+on\s*;", t):
        out.append(d.f("OGX-137", "server_tokens on", line=line_of(d.text, "server_tokens")))
    return out

def _apache_legacy(prot: str) -> bool:
    toks = prot.split()
    enabled: Set[str] = set()
    for tk in toks:
        sign = tk[0] if tk[0] in "+-" else ""
        name = tk.lstrip("+-")
        names = {"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "SSLv3"} if name.lower() == "all" else {name}
        if sign == "-":
            enabled -= names
        elif sign == "+" or not sign:
            enabled |= names
    return bool(enabled & {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"})

def check_apache(d: Doc, t: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    glob_proto = re.search(r"(?im)^\s*SSLProtocol\s+(.+)$", t)
    for addr, body, ln in apache_vhosts(t):
        if not re.search(r"ProxyPass", body, re.I):
            continue
        ssl = bool(re.search(r"(?im)^\s*SSLEngine\s+on", body)) or ":443" in addr
        redirect = bool(re.search(r"(?i)(Redirect\s+(permanent\s+|301\s+)?/\S*\s+https://|RewriteRule.*https://)",
                                  body))
        if not ssl and not redirect:
            out.append(d.f("OGX-130", "<VirtualHost " + addr + "> proxies without TLS", line=ln))
        pm = re.search(r"(?im)^\s*SSLProtocol\s+(.+)$", body) or glob_proto
        if ssl and pm and _apache_legacy(pm.group(1)):
            out.append(d.f("OGX-131", "SSLProtocol " + pm.group(1).strip(), line=ln))
        if not re.search(r"X-Graylog-Server-URL", body, re.I):
            out.append(d.f("OGX-132", "missing RequestHeader X-Graylog-Server-URL", line=ln))
        if re.search(r"(?im)^\s*(SSLProxyVerify\s+none|SSLProxyCheckPeerName\s+off|SSLProxyCheckPeerCN\s+off)", body):
            out.append(d.f("OGX-136", "SSLProxyVerify none / CheckPeerName off", line=ln))
        for pp in re.findall(r"(?im)^\s*ProxyPass\s+\S+\s+(\S+)", body):
            sc, host, _p, _u, _pw = parse_url(pp)
            if sc == "http" and host and host_scope(host) != "loopback":
                out.append(d.f("OGX-138", "ProxyPass " + pp, line=ln))
        if re.search(r"(?i)Header\s+(always\s+)?set\s+Access-Control-Allow-Origin\s+[\"']?\*", body):
            out.append(d.f("OGX-134", "Header set Access-Control-Allow-Origin *", line=ln))
        if ssl and not re.search(r"Strict-Transport-Security", body, re.I):
            out.append(d.f("OGX-135", "no Strict-Transport-Security header", line=ln))
    st = re.search(r"(?im)^\s*ServerTokens\s+(Full|OS|Major|Minor|Min)\b", t)
    if st:
        out.append(d.f("OGX-137", "ServerTokens " + st.group(1), line=line_of(d.text, "ServerTokens")))
    return out

def check_proxy(d: Doc) -> List[Dict[str, Any]]:
    if d.kind != "proxy":
        return []
    t = _strip_hash_comments(d.text)
    out: List[Dict[str, Any]] = []
    if re.search(r"\bproxy_pass\b", t):
        out.extend(check_nginx(d, t))
    if re.search(r"<VirtualHost|\bProxyPass\b", t, re.I):
        out.extend(check_apache(d, t))
    return out
