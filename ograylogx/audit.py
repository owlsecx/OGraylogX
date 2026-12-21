from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .checks_exports import check_export_identity, check_export_secrets, check_inputs, check_streams, check_users, find_inputs
from .checks_hygiene import check_hygiene, check_perms
from .checks_identity import check_identity_conf, check_ops, check_session_conf
from .checks_pipeline import check_pipeline, pipeline_sources, split_rules
from .checks_proxy import check_proxy
from .checks_server import check_backend, check_email, check_http, check_mongo, check_password_secret, check_root_account
from .checks_tree import check_tree
from .context import Ctx
from .discover import expand_input
from .doc import Doc
from .finding import finding
from .grade import compute_score, dedupe, sort_findings
from .helpers import mask_uri, tb
from .meta import __version__
from .severity import KINDS, _SEV_RANK, sev_at_least
from .ui import stamp

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OGX-143", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

_CHECKS: Dict[str, List[Any]] = {
    "server":   [check_password_secret, check_root_account, check_http, check_backend, check_mongo, check_email,
                 check_identity_conf, check_session_conf, check_ops, check_hygiene],
    "export":   [check_inputs, check_export_secrets, check_export_identity, check_streams, check_users,
                 check_pipeline, check_ops, check_hygiene],
    "pipeline": [check_pipeline, check_hygiene],
    "proxy":    [check_proxy, check_hygiene],
    "tree":     [check_tree],
}
_CHECKS["yml"] = _CHECKS["server"]
def doc_summary(d: Doc) -> Dict[str, Any]:
    s: Dict[str, Any] = {"role": KINDS.get(d.kind, d.kind)}
    if d.kind in ("server", "yml"):
        s["http"] = (d.get("http_bind_address") or d.get("rest_listen_uri") or "127.0.0.1:9000 (default)") + \
            (" tls" if tb(d.get("http_enable_tls")) or tb(d.get("rest_enable_tls")) else " plaintext")
        s["leader"] = d.get("is_leader", "is_master") or "true (default)"
        s["search"] = mask_uri(d.get("elasticsearch_hosts", "opensearch_hosts") or "-")[:70]
        s["mongodb"] = mask_uri(d.get("mongodb_uri") or "-")[:70]
        s["journal"] = "disabled" if tb(d.get("message_journal_enabled")) is False else "enabled"
        s["keys"] = len(d.data)
    elif d.kind == "export":
        s["inputs"] = len(find_inputs(d.json)) if d.json is not None else 0
        s["pipeline_rules"] = sum(len(split_rules(x[0])) for x in pipeline_sources(d))
        s["type"] = "content pack" if isinstance(d.json, dict) and ("entities" in d.json or
                                                                    "content_pack" in str(d.json)[:400]) else "JSON"
    elif d.kind == "pipeline":
        s["rules"] = len(split_rules(d.text))
    elif d.kind == "proxy":
        s["server"] = "nginx" if "proxy_pass" in d.text else "apache" if "ProxyPass" in d.text else "?"
        s["tls"] = "yes" if re.search(r"\bssl\b|SSLEngine\s+on", d.text, re.I) else "plaintext"
    return s

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.text and not d.read_error and d.kind != "tree":
        d.load()
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    if d.read_error:
        ff.append(finding("OGX-144", file=d.display, evidence=d.read_error))
    else:
        if d.parse_error:
            ff.append(finding("OGX-144", file=d.display, evidence=d.parse_error))
        for fn in _CHECKS.get(d.kind, []):
            _safe_run(ff, lambda fn=fn: fn(d), d.display)
        if d.kind != "tree":
            _safe_run(ff, lambda: check_perms(d), d.display)
        try:
            summary = doc_summary(d)
        except Exception as e:
            ff.append(finding("OGX-143", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OGX-142", file=d.display,
                          evidence=KINDS.get(d.kind, d.kind) + (", " + str(len(d.data)) + " keys" if d.data else "")))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.path), "kind": d.kind, "role": summary.get("role", KINDS.get(d.kind)),
        "summary": summary, "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, group: bool = True) -> Dict[str, Any]:
    """targets: kind → list of files (or directories for 'tree'; 'auto' entries are expanded)."""
    flat: Dict[str, List[Path]] = {k: [] for k in KINDS}
    for k, paths in targets.items():
        for p in paths:
            if k == "auto" or (k != "tree" and p.is_dir()):
                for kk, vv in expand_input(p).items():
                    flat[kk].extend(vv)
            else:
                flat.setdefault(k, []).append(p)
    reports: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for kind in ("server", "yml", "export", "pipeline", "proxy", "tree"):
        for p in flat.get(kind, []):
            key = (kind, str(p.resolve()) if p.exists() else str(p))
            if key in seen:
                continue
            seen.add(key)
            disp = ctx.display(p) + ("/" if kind == "tree" else "")
            reports.append(audit_doc(Doc(kind, p, ctx, disp).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OGraylogX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
