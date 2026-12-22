<h1 align="center">🦉 OGraylogX</h1>

<p align="center"><b>Graylog Server Configuration Hardening Auditor</b><br/>
server.conf · graylog.yml · inputs · streams · pipelines · MongoDB · ES/OS · LDAP/OIDC · TLS · proxy</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **OFFLINE & READ-ONLY.** OGraylogX parses configuration and export files and
> reports — it never connects to a Graylog node, MongoDB or search backend and
> never changes anything. Secrets are masked in all output.

## 📌 Overview

OGraylogX is an **offline Graylog hardening auditor**. It ships stdlib
**properties / YAML-lite / JSON / pipeline / proxy** parsers and audits
`server.conf` and `graylog.yml` for **`password_secret`, root password hash,
HTTP/TLS, trusted proxies, CORS, Elasticsearch/OpenSearch hosts, MongoDB URI,
SMTP and journal** settings. It reviews **LDAP / AD / OIDC / trusted-header
auth**, **input / stream / pipeline / user / content-pack exports**, the
**`/etc/graylog` tree and plugin directory modes**, and **nginx / Apache
reverse-proxy** snippets. Secrets are masked everywhere; findings carry **CWE +
MITRE ATT&CK** references and reports export to **TXT / Markdown / JSON / CSV /
SARIF 2.1.0**.

## 💭 Why I built this

Graylog holds the logs — which makes its own configuration a high-value target,
and it spreads across `server.conf`, `graylog.yml`, the Mongo URI, the search
backend hosts, the LDAP/OIDC settings, the exported inputs and pipelines, and
the reverse proxy in front. A shared `password_secret`, a dictionary root hash,
an http:// search backend with embedded credentials, a world-readable config —
each is a quiet foothold. I wanted one offline auditor that reads every one of
those artefacts, masks the secrets so the report is safe to share, and maps the
findings to CWE / ATT&CK with hardened templates to copy from.

## ✨ Features

- **server.conf / graylog.yml** — password_secret, root hash, HTTP/TLS, trusted proxies, CORS, ES/OS hosts, MongoDB URI, SMTP, journal
- **Identity** — LDAP / AD / OIDC / trusted-header auth, session policy, plugin dir, version/EOL
- **Exports** — inputs, streams, pipelines, users, content packs; embedded tokens / passwords
- **Tree & proxy** — `/etc/graylog` tree & plugin dir modes; nginx / Apache reverse-proxy review
- **Parsers** — stdlib properties / YAML-lite / JSON / pipeline / proxy; secrets masked everywhere
- **Mapping** — CWE + MITRE ATT&CK, severity, remediation; hardened templates
- **Export** — TXT / Markdown / JSON / CSV / SARIF 2.1.0
- Self-test `--demo`, CI gates (`--fail-on` / `--min-severity`) and an interactive TUI

## 📥 Install

```bash
git clone https://github.com/owlsecx/OGraylogX.git
cd OGraylogX
pip install .           # installs the `OGraylogX` command
# or: python3 -m ograylogx
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OGraylogX                                       # interactive TUI
OGraylogX --server server.conf                  # audit server.conf
OGraylogX --yml graylog.yml                      # audit graylog.yml
OGraylogX --export inputs.json --pipeline rules.conf
OGraylogX --proxy nginx.conf                     # reverse-proxy snippet
OGraylogX -r /mnt/root --scan                   # discover configs under an offline root
OGraylogX --server server.conf --format sarif -o ogx.sarif
OGraylogX --server server.conf --fail-on high    # CI gate (exit 2)
OGraylogX --explain OGX-004                       # explain a rule
OGraylogX --template server                        # print a hardened template
OGraylogX --demo                                  # built-in self-test
```

## 🗂️ Project layout

A Python package (`ograylogx/`): `colours`, `ui`, `config`, `severity`,
`rules_catalog`, `finding`, `graylog_data`, `context`, `helpers`, `parsers`,
`doc`, `checks_server`, `checks_identity`, `checks_hygiene`, `checks_exports`,
`checks_pipeline`, `checks_proxy`, `checks_tree`, `discover`, `grade`, `audit`,
`render`, `exporters`, `save_export`, `templates`, `demo`, `modules`, `menu`,
`cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OGraylogX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
