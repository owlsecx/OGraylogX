from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .context import Ctx
from .finding import finding
from .helpers import unwrap_cp
from .parsers import parse_properties, parse_yaml_flat

class Doc:
    """One audited file (or tree) with its parsed representation."""

    def __init__(self, kind: str, path: Path, ctx: Ctx, display: str = "") -> None:
        self.kind = kind
        self.path = path
        self.ctx = ctx
        self.display = display or ctx.display(path)
        self.text = ""
        self.data: Dict[str, str] = {}
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
        self.json: Any = None
        self.read_error = ""
        self.parse_error = ""

    def load(self) -> "Doc":
        if self.kind == "tree":
            return self
        try:
            raw = self.path.read_bytes()
            if len(raw) > 32 * 1024 * 1024:
                raise OSError("file larger than 32 MiB — skipped")
            self.text = raw.decode("utf-8", errors="replace")
        except OSError as e:
            self.read_error = str(e)
            return self
        if self.kind == "server":
            self.data, self.lines, self.dups = parse_properties(self.text)
        elif self.kind == "yml":
            self.data, self.lines, self.dups = parse_yaml_flat(self.text)
        elif self.kind == "export":
            try:
                self.json = unwrap_cp(json.loads(self.text))
            except ValueError as e:
                self.parse_error = "invalid JSON: " + str(e)
        return self

    def get(self, *keys: str) -> Optional[str]:
        for k in keys:
            if k in self.data:
                return self.data[k]
        return None

    def key_of(self, *keys: str) -> str:
        for k in keys:
            if k in self.data:
                return k
        return keys[0]

    def line(self, *keys: str) -> int:
        for k in keys:
            if k in self.lines:
                return self.lines[k]
        return 0

    def f(self, rid: str, evidence: str = "", key: str = "", line: int = 0, **kw: Any) -> Dict[str, Any]:
        return finding(rid, evidence=evidence, file=self.display, line=line or (self.line(key) if key else 0),
                       **kw)

    def resolve(self, p: str) -> Path:
        return self.ctx.real(p, base=self.path.parent)
