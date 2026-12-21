from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .rules_catalog import RULES
from .severity import CATEGORIES

_TPL_SERVER = """# OGraylogX hardened Graylog server.conf baseline (Graylog 6.x)
# Owner root:graylog, mode 0640.  Generate secrets — never reuse the examples from docs.
is_leader = true
node_id_file = /etc/graylog/server/node-id
# pwgen -N 1 -s 96   (identical on every node of the cluster)
password_secret = <pwgen -N 1 -s 96>
# echo -n '<long break-glass passphrase>' | sha256sum | cut -d' ' -f1
root_password_sha2 = <sha256 of break-glass passphrase>
root_username = gl-breakglass
root_email = secops@example.com
root_timezone = UTC
bin_dir = /usr/share/graylog-server/bin
data_dir = /var/lib/graylog-server
plugin_dir = /usr/share/graylog-server/plugin
# Bind to loopback behind a TLS reverse proxy — and still encrypt the local hop.
http_bind_address = 127.0.0.1:9000
http_publish_uri = https://graylog.example.com/
http_external_uri = https://graylog.example.com/
http_enable_tls = true
http_tls_cert_file = /etc/graylog/tls/graylog.crt
http_tls_key_file = /etc/graylog/tls/graylog.key
trusted_proxies = 127.0.0.1/32
http_enable_cors = false
enabled_tls_protocols = TLSv1.2,TLSv1.3
# Search backend: TLS + dedicated user (credentials via root-only env / keystore).
elasticsearch_hosts = https://opensearch-1.example.internal:9200,https://opensearch-2.example.internal:9200
elasticsearch_discovery_enabled = false
allow_leading_wildcard_searches = false
query_time_range_limit = P30D
mongodb_uri = mongodb://127.0.0.1:27017/graylog
message_journal_enabled = true
message_journal_dir = /var/lib/graylog-server/journal
message_journal_max_size = 5gb
transport_email_enabled = true
transport_email_hostname = smtp.example.com
transport_email_port = 587
transport_email_use_auth = false
transport_email_use_tls = true
transport_email_use_ssl = false
transport_email_from_email = graylog@example.com
transport_email_web_interface_url = https://graylog.example.com
"""

_TPL_NGINX = """# OGraylogX hardened nginx front-end for Graylog
server_tokens off;

server {
    listen 80;
    server_name graylog.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name graylog.example.com;
    ssl_certificate     /etc/ssl/graylog/fullchain.pem;
    ssl_certificate_key /etc/ssl/graylog/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options nosniff always;

    location / {
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Graylog-Server-URL https://$server_name/;
        proxy_pass https://127.0.0.1:9000/;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/graylog/tls/ca.pem;
        proxy_ssl_name graylog.example.com;
    }
}
"""

_TPL_INPUTS = """{
  "inputs": [
    {"title": "Beats (mutual TLS)", "type": "org.graylog.plugins.beats.Beats2Input", "global": false,
     "configuration": {"bind_address": "10.0.0.10", "port": 5044, "tls_enable": true, "tls_cert_file": "/etc/graylog/tls/inputs.crt", "tls_key_file": "/etc/graylog/tls/inputs.key", "tls_client_auth": "required", "tls_client_auth_cert_file": "/etc/graylog/tls/senders-ca.crt", "max_message_size": 2097152}},
    {"title": "GELF TCP (mutual TLS)", "type": "org.graylog2.inputs.gelf.tcp.GELFTCPInput", "global": false,
     "configuration": {"bind_address": "10.0.0.10", "port": 12201, "tls_enable": true, "tls_cert_file": "/etc/graylog/tls/inputs.crt", "tls_key_file": "/etc/graylog/tls/inputs.key", "tls_client_auth": "required", "tls_client_auth_cert_file": "/etc/graylog/tls/senders-ca.crt"}}
  ]
}
"""

_TPL_PIPELINE = r"""rule "redact credentials"
when
  regex("(?i)(password|passwd|secret|token)\\s*[=:]", to_string($message.message)).matches == true
then
  set_field("message", regex_replace("(?i)(password|passwd|secret|token)(\\s*[=:]\\s*)\\S+", to_string($message.message), "$1$2****"));
  remove_field("password");
  remove_field("token");
end
"""

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "server":   ("server.conf", _TPL_SERVER),
    "nginx":    ("graylog-nginx.conf", _TPL_NGINX),
    "inputs":   ("graylog-inputs.json", _TPL_INPUTS),
    "pipeline": ("redact-credentials.rule", _TPL_PIPELINE),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join("# ---- " + HARDENED_TEMPLATES[k][0] + " ----\n" + HARDENED_TEMPLATES[k][1]
                     for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OGX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  scope       : " + r["product"],
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
