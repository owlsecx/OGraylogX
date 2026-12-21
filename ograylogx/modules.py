from __future__ import annotations

import re
import secrets as _secrets
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit import audit_targets, filter_min
from .checks_server import secret_quality
from .colours import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .context import Ctx
from .demo import run_demo
from .discover import discover
from .graylog_data import KNOWN_ROOT_HASHES
from .meta import __author__, __license__, __version__, __website__
from .render import render_findings, render_result, top_actions
from .rules_catalog import RULES
from .save_export import _safe_name, offer_clipboard, offer_export, offer_save
from .severity import CATEGORIES, KINDS, SEVERITIES, _SEV_PENALTY, sev_label
from .templates import HARDENED_TEMPLATES, explain_rule
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

_KIND_HINTS: Dict[str, Tuple[str, str, bool]] = {
    "server":   ("e.g. /etc/graylog/server/server.conf (Java properties).", "server.conf / graylog.conf path", False),
    "yml":      ("e.g. graylog.yml (enterprise / container style YAML).", "graylog.yml path", False),
    "export":   ("Input / stream / pipeline / content-pack / user export (JSON).", "JSON export path", False),
    "pipeline": ("Pipeline rule source (.rule) — rule \"...\" when ... then ... end.", "Pipeline rule file", False),
    "proxy":    ("nginx server block or Apache <VirtualHost> fronting Graylog.", "Proxy config path", False),
    "tree":     ("Graylog config directory, e.g. /etc/graylog (modes + every config inside).", "Directory", True),
}

def _module_audit_kind(kind: str) -> None:
    print_header("Audit " + KINDS[kind])
    h, prompt, is_dir = _KIND_HINTS[kind]
    hint(h)
    p = _ask_path(prompt, must_dir=is_dir)
    if not p:
        return
    targets: Dict[str, List[Path]] = {k: [] for k in KINDS}
    if kind == "tree":
        targets["auto"] = [p]
    else:
        targets[kind].append(p)
    _run_and_show(targets, Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Graylog configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No Graylog configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(9) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc/graylog, plugin dir, nginx / Apache sites ... Read-only, no network.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_secret_tools() -> None:
    print_header("password_secret / root_password_sha2 tools")
    hint("Values are evaluated offline and never stored; output is masked unless show_secrets is on.")
    ch = menu_choice({"1": "Check a password_secret", "2": "Check a root_password_sha2",
                      "3": "Generate a password_secret (96 chars)"}, "Tool")
    if ch == "1":
        q, why = secret_quality(ask("password_secret"))
        rid = {"empty": "OGX-001", "placeholder": "OGX-004", "short": "OGX-002", "weak": "OGX-003",
               "strong": "OGX-145"}[q]
        print("  │ " + sev_label(RULES[rid]["severity"]) + " " + RULES[rid]["title"] + " — " + why)
    elif ch == "2":
        v = ask("root_password_sha2").strip().lower()
        rid = "OGX-007" if not re.fullmatch(r"[0-9a-f]{64}", v) else "OGX-006" if v in KNOWN_ROOT_HASHES else "OGX-147"
        print("  │ " + sev_label(RULES[rid]["severity"]) + " " + RULES[rid]["title"])
    elif ch == "3":
        ok("password_secret = " + _secrets.token_urlsafe(72)[:96])
        hint("Set the identical value on every node, then restart the cluster.")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Scope", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OGX-006 or 6)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): HARDENED_TEMPLATES[k][0] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[keys[int(ch) - 1]]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OGraylogX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Scope: Graylog server config, inputs, streams/pipelines, auth, TLS files and the fronting proxy.")
    hint("Out of scope: full Elasticsearch/OpenSearch (OElasticX), Zabbix, Prometheus, generic logging.")
    hint("Secrets (password_secret, URIs, tokens) are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
