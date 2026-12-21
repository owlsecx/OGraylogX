from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List

from .config import CONFIG
from .context import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .doc import Doc
from .finding import finding

_KEYFILE_RE = re.compile(r"\.(key|p12|pfx|jks|keystore|pkcs12)$|(^|[-_.])key\.pem$|private.*\.pem$", re.I)

def check_tree(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.kind != "tree" or not CONFIG.get("check_perms", True):
        return out
    n = 0
    maxf = int(CONFIG.get("max_files", 400))
    base_depth = len(d.path.parts)
    for dp, dns, fns in os.walk(d.path):
        p = Path(dp)
        if len(p.parts) - base_depth >= int(CONFIG.get("max_depth", 8)):
            dns[:] = []
        m = file_mode(p) or 0
        if is_world_writable(p) and not m & stat.S_ISVTX:
            rid = "OGX-122" if p.name in ("plugin", "plugins") else "OGX-125"
            out.append(finding(rid, evidence=d.ctx.display(p) + " mode " + mode_str(p), file=d.ctx.display(p)))
        for fn in sorted(fns):
            n += 1
            if n > maxf:
                break
            fp = p / fn
            if fp.is_symlink():
                continue
            if fn.endswith(".jar") and (is_world_writable(fp) or is_group_writable(fp)):
                out.append(finding("OGX-123", evidence=d.ctx.display(fp) + " mode " + mode_str(fp),
                                   file=d.ctx.display(fp)))
            elif _KEYFILE_RE.search(fn) and (is_world_readable(fp) or is_group_readable(fp)):
                looks_key = True
                if fn.endswith(".pem"):
                    try:
                        looks_key = b"PRIVATE KEY" in fp.read_bytes()[:8192]
                    except OSError:
                        looks_key = False
                if looks_key:
                    out.append(finding("OGX-124", evidence=d.ctx.display(fp) + " mode " + mode_str(fp),
                                       file=d.ctx.display(fp),
                                       severity="high" if is_world_readable(fp) else "medium"))
    return out
