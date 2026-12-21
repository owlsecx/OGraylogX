from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .config import CONFIG
from .context import is_world_writable
from .parsers import classify_text
from .severity import KINDS

_DISCOVERY_DIRS: Tuple[str, ...] = (
    "etc/graylog", "etc/graylog-server", "opt/graylog", "usr/share/graylog-server/plugin",
    "etc/nginx/conf.d", "etc/nginx/sites-enabled", "etc/nginx/sites-available", "etc/apache2/sites-enabled",
    "etc/apache2/sites-available", "etc/httpd/conf.d", "srv/graylog", "var/lib/graylog-server/exports",
)

_SKIP_EXT = (".jar", ".so", ".gz", ".zip", ".png", ".jpg", ".log", ".lock", ".pid", ".crt", ".pem", ".key",
             ".p12", ".jks", ".der", ".class", ".bin")

def classify_path(p: Path) -> Optional[str]:
    if p.suffix.lower() in _SKIP_EXT or p.name.startswith("."):
        return None
    try:
        if p.stat().st_size > 8 * 1024 * 1024:
            return None
        text = p.read_text(encoding="utf-8", errors="replace")[:20000]
    except OSError:
        return None
    k = classify_text(p.name, text)
    if k == "export" and not re.search(r"org\.graylog|graylog|\"inputs\"|\"streams\"|\"pipelines?\"|"
                                       r"\"content_pack|\"entities\"|\"rules\"", text, re.I):
        return None
    return k

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in KINDS}
    limit = limit or int(CONFIG.get("max_files", 400))
    n = 0
    for rel in _DISCOVERY_DIRS:
        base = root / rel
        if not base.is_dir():
            continue
        if rel.startswith(("etc/graylog", "opt/graylog", "srv/graylog")):
            if base not in found["tree"]:
                found["tree"].append(base)
        for dp, dns, fns in os.walk(base):
            if len(Path(dp).parts) - len(base.parts) >= int(CONFIG.get("max_depth", 8)):
                dns[:] = []
            for fn in sorted(fns):
                fp = Path(dp) / fn
                if fp.is_symlink() and not fp.exists():
                    continue
                k = classify_path(fp)
                if k:
                    found[k].append(fp)
                    n += 1
                    if n >= limit:
                        return found
    plug = root / "usr/share/graylog-server/plugin"
    if plug.is_dir() and is_world_writable(plug):
        found["tree"].append(plug)
    return found

def expand_input(p: Path) -> Dict[str, List[Path]]:
    """A directory argument becomes a tree audit plus every classifiable file below it."""
    res: Dict[str, List[Path]] = {k: [] for k in KINDS}
    if p.is_file():
        k = classify_path(p) or ("export" if p.suffix.lower() == ".json" else
                                 "yml" if p.suffix.lower() in (".yml", ".yaml") else "server")
        res[k].append(p)
        return res
    res["tree"].append(p)
    n = 0
    for dp, dns, fns in os.walk(p):
        if len(Path(dp).parts) - len(p.parts) >= int(CONFIG.get("max_depth", 8)):
            dns[:] = []
        for fn in sorted(fns):
            k = classify_path(Path(dp) / fn)
            if k:
                res[k].append(Path(dp) / fn)
                n += 1
                if n >= int(CONFIG.get("max_files", 400)):
                    return res
    return res
