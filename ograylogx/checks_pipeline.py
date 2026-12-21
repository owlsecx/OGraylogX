from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .doc import Doc
from .graylog_data import _AUTH_FAIL_RE
from .helpers import line_of, mask_line, walk_json

_SECRET_WORD = r"(password|passwd|pwd|secret|token|api_?key|authorization|credential)"

def pipeline_sources(d: Doc) -> List[Tuple[str, int]]:
    """(source text, base line) for .rule files and JSON 'source' strings."""
    if d.kind == "pipeline":
        return [(d.text, 1)]
    res: List[Tuple[str, int]] = []
    if d.kind == "export" and d.json is not None:
        for _p, k, v, _parent in walk_json(d.json):
            if k in ("source", "rule_source") and isinstance(v, str) and re.search(r"\brule\s+\"", v):
                res.append((v, line_of(d.text, "\"" + k + "\"")))
    return res

def split_rules(src: str) -> List[Tuple[str, str, int]]:
    """(name, body, offset-line) for each `rule "x" ... end` block."""
    out = []
    for m in re.finditer(r"rule\s+\"([^\"]*)\"(.*?)\bend\b", src, re.S):
        out.append((m.group(1), m.group(2), src.count("\n", 0, m.start())))
    return out

def _weak_redaction(then: str) -> bool:
    for m in re.finditer(r"\b(regex_replace|replace)\s*\(([^\n]*)", then):
        fn, args = m.group(1), m.group(2)
        if not re.search(_SECRET_WORD, args, re.I):
            continue
        if fn == "replace":
            return True
        if re.search(r"\\{1,2}w[+*]|\[a-zA-Z0-9\][+*]|\[A-Za-z0-9\][+*]|\\{1,2}d[+*]", args) and \
                not re.search(r"\\{1,2}S|\[\^|\.\*|\.\+", args):
            return True
    return False

def check_pipeline(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for src, base in pipeline_sources(d):
        for name, body, off in split_rules(src):
            ln = base + off if d.kind == "pipeline" else base
            parts = re.split(r"\bthen\b", body, maxsplit=1)
            when, then = (parts[0], parts[1]) if len(parts) == 2 else (body, "")
            tag = "rule '" + name + "'"
            if re.search(r"\bdrop_message\s*\(", then) and _AUTH_FAIL_RE.search(when + " " + name):
                out.append(d.f("OGX-091", tag + " drops auth-failure events", line=ln))
            if not re.search(_SECRET_WORD, body, re.I):
                continue
            if _weak_redaction(then):
                out.append(d.f("OGX-092", tag + " masks secrets with a literal / word-only pattern", line=ln))
            for m in re.finditer(r"\bdebug\s*\((.*?)\)\s*;", then, re.S):
                arg = m.group(1)
                if re.search(_SECRET_WORD, arg, re.I) or ("$message" in arg and re.search(_SECRET_WORD, when, re.I)):
                    out.append(d.f("OGX-093", tag + " debug(" + mask_line(arg.strip())[:60] + ")", line=ln))
            for m in re.finditer(r"\bset_field\s*\(\s*\"([^\"]+)\"\s*,\s*(.*?)\)\s*;", then, re.S):
                tgt, expr = m.group(1), m.group(2)
                if re.search(r"\$message\.[a-z_]*" + _SECRET_WORD, expr, re.I) and \
                        not re.search(r"regex_replace|replace|sha256|sha1|md5|murmur3", expr):
                    out.append(d.f("OGX-094", tag + " set_field(\"" + tgt + "\", " + expr.strip()[:50] + ")",
                                   line=ln))
    return out
