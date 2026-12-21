from __future__ import annotations

import hashlib
import json
import os
import secrets as _secrets
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit import audit_targets
from .config import CONFIG
from .context import Ctx
from .exporters import EXPORTERS
from .helpers import mask_secret
from .render import render_result
from .rules_catalog import RULES
from .severity import KINDS
from .templates import _TPL_INPUTS, _TPL_NGINX, _TPL_PIPELINE, _TPL_SERVER
from .ui import err, info, ok, print_header, section

_DEMO_SECRETS: List[str] = [
    "SmtpRelayPass2024!", "Opens3archPw", "LdapBindPw!2024", "OidcClientSecretValue123", "InputKeyPass99",
    "1k3h5g7f9d2s4a6p8o0i2u4y6t8r0e2w4q6", "PlainBindPw123", "5f1c0b8e-2d7a-4b9c-8e3f-a1b2c3d4e5f6",
    "short-secret-1",
]

_DEMO_SERVER_WEAK = """# Graylog 4.3 server configuration — OGraylogX demo (deliberately insecure)
is_leader = true
node_id_file = @D@/etc/graylog/server/node-id
password_secret = changeme
root_username = admin
root_password_sha2 = @ADMINHASH@
bin_dir = @D@/usr/share/graylog-server/bin
data_dir = @D@/var/lib/graylog-server
plugin_dir = @D@/usr/share/graylog-server/plugin
http_bind_address = 0.0.0.0:9000
http_enable_tls = false
http_external_uri = http://graylog.example.com/
http_enable_cors = true
enabled_tls_protocols = TLSv1,TLSv1.1,TLSv1.2
elasticsearch_hosts = http://graylog:Opens3archPw@10.0.0.21:9200,http://10.0.0.22:9200
elasticsearch_discovery_enabled = true
allow_leading_wildcard_searches = true
mongodb_uri = mongodb://graylog:graylog@10.0.0.30:27017/graylog?tlsAllowInvalidCertificates=true
message_journal_enabled = false
message_journal_dir = @D@/var/lib/graylog-server/journal
processor_wait_strategy = blocking
transport_email_enabled = true
transport_email_hostname = smtp.example.com
transport_email_use_auth = true
transport_email_use_tls = false
transport_email_use_ssl = false
transport_email_auth_username = graylog@example.com
transport_email_auth_password = SmtpRelayPass2024!
transport_email_web_interface_url = http://graylog.example.com
ldap_uri = ldap://dc01.corp.example.com:389
ldap_tls_verify_certificates = false
ldap_system_password = LdapBindPw!2024
password_secrte = typo-value
"""

_DEMO_YML_WEAK = """# graylog.yml — legacy 2.x style node with OIDC (OGraylogX demo)
rest_listen_uri: http://0.0.0.0:9000/api/
web_listen_uri: http://0.0.0.0:9000/
password_secret: short-secret-1
root_password_sha2: admin123
http:
  session_timeout: 30d
oidc:
  issuer: http://sso.example.com/realms/graylog
  client_secret: OidcClientSecretValue123
  redirect_uri: http://graylog.example.com/callback
  skip_tls_verify: true
trusted_header_auth:
  enabled: true
cors_allowed_origins: "*"
"""

_DEMO_INPUTS_WEAK = """{
  "server_version": "4.3.9",
  "inputs": [
    {"title": "GELF UDP", "type": "org.graylog2.inputs.gelf.udp.GELFUDPInput", "global": true, "configuration": {"bind_address": "0.0.0.0", "port": 12201}},
    {"title": "GELF TCP", "type": "org.graylog2.inputs.gelf.tcp.GELFTCPInput", "global": true, "configuration": {"bind_address": "0.0.0.0", "port": 12201, "tls_enable": false}},
    {"title": "Beats", "type": "org.graylog.plugins.beats.Beats2Input", "global": true, "configuration": {"bind_address": "0.0.0.0", "port": 5044, "tls_enable": false}},
    {"title": "Raw TCP", "type": "org.graylog2.inputs.raw.tcp.RawTCPInput", "global": true, "configuration": {"bind_address": "0.0.0.0", "port": 5555}},
    {"title": "Syslog TLS", "type": "org.graylog2.inputs.syslog.tcp.SyslogTCPInput", "global": true, "configuration": {"bind_address": "0.0.0.0", "port": 6514, "tls_enable": true, "tls_cert_file": "",
                       "tls_client_auth": "disabled", "tls_key_password": "InputKeyPass99"}},
    {"title": "GELF HTTP", "type": "org.graylog2.inputs.gelf.http.GELFHttpInput", "global": false, "configuration": {"bind_address": "10.0.0.5", "port": 12202, "enable_cors": true,
                       "max_message_size": 524288000, "tls_enable": true,
                       "tls_cert_file": "/etc/graylog/tls/in.crt", "tls_client_auth": "required"}}
  ],
  "api_token": {"name": "automation", "token": "1k3h5g7f9d2s4a6p8o0i2u4y6t8r0e2w4q6"},
  "users": [
    {"username": "ops", "roles": ["Admin"]},
    {"username": "svc", "roles": ["Reader"], "session_timeout_ms": 2592000000}
  ],
  "session_id": "5f1c0b8e-2d7a-4b9c-8e3f-a1b2c3d4e5f6"
}
"""

_DEMO_STREAMS_WEAK = r"""{
  "streams": [
    {"title": "Drop noisy auth", "matching_type": "AND", "remove_matches_from_default_stream": true,
     "rules": [{"field": "message", "value": "Failed password", "type": 3, "inverted": false}]},
    {"title": "Security", "matching_type": "AND",
     "rules": [{"field": "message", "value": "authentication failure", "type": 3, "inverted": true}]}
  ],
  "pipeline_rules": [
    {"title": "mask passwords",
     "source": "rule \"mask passwords\"\nwhen\n  has_field(\"message\")\nthen\n  set_field(\"message\", regex_replace(\"password=\\\\w+\", to_string($message.message), \"password=***\"));\nend"}
  ],
  "authentication": {"type": "ldap", "config": {
    "server_urls": ["ldap://dc02.corp.example.com:389"], "transport_security": "none",
    "verify_certificates": false, "system_user_dn": "", "system_user_password": "PlainBindPw123"}}
}
"""

_DEMO_PIPELINE_WEAK = """rule "drop failed logins"
when
  contains(to_string($message.message), "Failed password")
then
  drop_message();
end

rule "debug secrets"
when
  has_field("password")
then
  debug(concat("pw=", to_string($message.password)));
  set_field("user_secret_copy", to_string($message.password));
  set_field("message", replace(to_string($message.message), "password", "********"));
end
"""

_DEMO_NGINX_WEAK = """# graylog reverse proxy — OGraylogX demo (deliberately insecure)
server_tokens on;
server {
    listen 80;
    server_name graylog.example.com;
    location / {
        proxy_pass http://10.0.0.10:9000/;
        add_header Access-Control-Allow-Origin "*";
    }
}
server {
    listen 443 ssl;
    server_name graylog.example.com;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    location / {
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_pass https://graylog-backend.example.com:9000/;
    }
}
"""

_DEMO_APACHE_WEAK = """# graylog Apache front-end — OGraylogX demo
ServerTokens Full
<VirtualHost *:443>
    ServerName graylog.example.com
    SSLEngine on
    SSLProtocol all -SSLv3
    SSLProxyEngine on
    SSLProxyVerify none
    SSLProxyCheckPeerName off
    ProxyPass / https://127.0.0.1:9000/
    ProxyPassReverse / https://127.0.0.1:9000/
</VirtualHost>
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    'server.conf': [
        ('OGX-004', 'password_secret placeholder'), ('OGX-006', "root hash = sha256('admin')"), ('OGX-008', 'root_username admin'),
        ('OGX-010', '0.0.0.0 without TLS'), ('OGX-018', 'http:// external URI'), ('OGX-019', 'trusted_proxies empty behind LB'),
        ('OGX-021', 'CORS enabled'), ('OGX-022', 'TLSv1/1.1 enabled'), ('OGX-030', 'ES hosts http://'), ('OGX-031', 'ES credentials in URI'),
        ('OGX-032', 'discovery over http'), ('OGX-041', 'mongodb creds + world-readable'), ('OGX-042', 'mongo remote no TLS'),
        ('OGX-043', 'mongo invalid certs allowed'), ('OGX-045', 'mongo default password'), ('OGX-050', 'SMTP password plaintext'),
        ('OGX-051', 'SMTP auth without TLS'), ('OGX-052', 'email URL http'), ('OGX-060', 'LDAP verify off'), ('OGX-061', 'ldap:// no StartTLS'),
        ('OGX-062', 'LDAP bind password plaintext'), ('OGX-103', 'leading wildcard'), ('OGX-110', 'journal disabled'),
        ('OGX-111', 'journal dir world-readable'), ('OGX-112', 'Graylog 4.x EOL'), ('OGX-113', 'node-id writable'), ('OGX-114', 'data_dir 0777'),
        ('OGX-120', '0644 with secrets'), ('OGX-122', 'plugin dir world-writable'), ('OGX-123', 'plugin jar writable'),
        ('OGX-140', 'typo password_secrte'),],
    'graylog.yml': [
        ('OGX-002', 'password_secret < 16'), ('OGX-007', 'root hash not hex'), ('OGX-016', 'rest_listen_uri http'),
        ('OGX-017', 'web_listen_uri http'), ('OGX-064', 'OIDC client secret'), ('OGX-065', 'OIDC issuer http'),
        ('OGX-066', 'OIDC TLS verify skipped'), ('OGX-067', 'OIDC redirect http'), ('OGX-068', 'header auth w/o trusted_proxies'),
        ('OGX-101', '30 d session'), ('OGX-102', 'CORS *'),],
    'inputs.json': [
        ('OGX-070', 'GELF UDP 0.0.0.0'), ('OGX-071', 'GELF TCP no TLS'), ('OGX-072', 'Beats no TLS'), ('OGX-073', 'Raw TCP'),
        ('OGX-075', 'TLS without client auth'), ('OGX-076', 'input key password'), ('OGX-077', 'HTTP input CORS'), ('OGX-078', '500 MB messages'),
        ('OGX-079', 'TLS without cert'), ('OGX-080', 'API token in export'), ('OGX-083', 'session id in export'), ('OGX-100', 'user w/o timeout'),
        ('OGX-101', '30 d user session'), ('OGX-112', 'server_version 4.3'), ('OGX-120', 'world-readable export'),],
    'streams.json': [
        ('OGX-090', 'stream drops auth failures'), ('OGX-092', '\\w-only redaction'), ('OGX-060', 'LDAP verify off'),
        ('OGX-061', 'ldap:// without StartTLS'), ('OGX-063', 'anonymous LDAP bind'), ('OGX-081', 'bind password'),],
    'auth.rule': [
        ('OGX-091', 'drop_message on failed logins'), ('OGX-092', 'literal replace()'), ('OGX-093', 'debug() of password'),
        ('OGX-094', 'password copied to field'),],
    'graylog-nginx.conf': [
        ('OGX-130', 'port 80 proxy'), ('OGX-131', 'TLSv1 in ssl_protocols'), ('OGX-132', 'headers missing'), ('OGX-133', 'no proxy_ssl_verify'),
        ('OGX-134', 'ACAO *'), ('OGX-135', 'no HSTS'), ('OGX-137', 'server_tokens on'), ('OGX-138', 'remote http backend'),],
    'graylog-apache.conf': [
        ('OGX-131', 'SSLProtocol all -SSLv3'), ('OGX-132', 'no X-Graylog-Server-URL'), ('OGX-135', 'no HSTS'), ('OGX-136', 'SSLProxyVerify none'),
        ('OGX-137', 'ServerTokens Full'),],
    'etc/graylog': [
        ('OGX-124', 'TLS key world-readable'), ('OGX-125', 'tls dir world-writable'),],
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {"server": ["OGX-145", "OGX-146", "OGX-147"]}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_mkdir(p: Path, mode: int) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

_PEM_KEY = "-----BEGIN PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n"
_PEM_CRT = "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"

def _demo_node(base: Path, weak: bool) -> None:
    """Create the on-disk layout of a demo node: (path, mode, content|None for dirs)."""
    m = (lambda a, b: a if weak else b)  # noqa: E731
    layout: List[Tuple[str, int, Optional[str]]] = [
        ("usr/share/graylog-server/plugin", m(0o777, 0o755), None),
        ("usr/share/graylog-server/plugin/graylog-plugin-x.jar", m(0o666, 0o644), "DEMO-JAR\n"),
        ("var/lib/graylog-server", m(0o777, 0o750), None),
        ("var/lib/graylog-server/journal", m(0o755, 0o700), None),
        ("etc/graylog/server/node-id", m(0o666, 0o640), "demo-node-id\n"),
        ("etc/graylog/tls", m(0o777, 0o750), None),
        ("etc/graylog/tls/graylog.key", m(0o644, 0o600), _PEM_KEY),
        ("etc/graylog/tls/graylog.crt", 0o644, _PEM_CRT),
    ]
    for rel, mode, content in layout:
        if content is None:
            _demo_mkdir(base / rel, mode)
        else:
            _demo_write(base / rel, content, mode)
    for d_ in (base / "etc", base / "etc/graylog", base / "etc/graylog/server"):
        os.chmod(d_, 0o755)

def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    _demo_node(w, True)
    _demo_node(h, False)
    srv_w = _DEMO_SERVER_WEAK.replace("@D@", str(w)).replace("@ADMINHASH@", hashlib.sha256(b"admin").hexdigest())
    weak = {
        "server": _demo_write(w / "etc/graylog/server/server.conf", srv_w, 0o644),
        "yml": _demo_write(w / "etc/graylog/graylog.yml", _DEMO_YML_WEAK, 0o640),
        "inputs": _demo_write(w / "exports/inputs.json", _DEMO_INPUTS_WEAK, 0o644),
        "streams": _demo_write(w / "exports/streams.json", _DEMO_STREAMS_WEAK, 0o640),
        "pipeline": _demo_write(w / "exports/auth.rule", _DEMO_PIPELINE_WEAK, 0o644),
        "nginx": _demo_write(w / "proxy/graylog-nginx.conf", _DEMO_NGINX_WEAK, 0o644),
        "apache": _demo_write(w / "proxy/graylog-apache.conf", _DEMO_APACHE_WEAK, 0o644),
        "tree": w / "etc/graylog",
    }
    # hardened node = the shipped templates, re-pointed at temp paths and filled with fresh secrets
    secret = _secrets.token_urlsafe(72)[:96]
    _DEMO_SECRETS.append(secret)
    srv = _TPL_SERVER.replace("<pwgen -N 1 -s 96>", secret) \
        .replace("<sha256 of break-glass passphrase>", hashlib.sha256(_secrets.token_bytes(32)).hexdigest())
    for a in ("/etc/graylog", "/usr/share/graylog-server", "/var/lib/graylog-server"):
        srv = srv.replace(" " + a, " " + str(h) + a)
    hard = {
        "server": _demo_write(h / "etc/graylog/server/server.conf", srv, 0o640),
        "nginx": _demo_write(h / "proxy/graylog-nginx.conf", _TPL_NGINX, 0o644),
        "inputs": _demo_write(h / "exports/graylog-inputs.json", _TPL_INPUTS, 0o640),
        "pipeline": _demo_write(h / "exports/redact-credentials.rule", _TPL_PIPELINE, 0o644),
        "tree": h / "etc/graylog",
    }
    return {"weak": weak, "hard": hard}

def _demo_targets(paths: Dict[str, Path]) -> Dict[str, List[Path]]:
    t: Dict[str, List[Path]] = {k: [] for k in KINDS}
    for k, p in paths.items():
        kind = {"inputs": "export", "streams": "export", "nginx": "proxy", "apache": "proxy"}.get(k, k)
        t[kind].append(p)
    return t

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ograylogx-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets(_demo_targets(built["weak"]), ctx)
        res_h = audit_targets(_demo_targets(built["hard"]), ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by: Dict[str, Dict[str, Any]] = {}
        for r in res_w["reports"]:
            for key in _DEMO_EXPECT:
                if r["path"].endswith(key):
                    by[key] = r
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
        r = by.get("server.conf")
        if r and r["score"]["grade"] not in ("E", "F"):
            err("weak server.conf graded " + r["score"]["grade"] + " (expected E/F)")
            missed.append("grade-server")
        section("hardened set (server.conf, nginx, inputs, pipeline, tree)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(8) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
