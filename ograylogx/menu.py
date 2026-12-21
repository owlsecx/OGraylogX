from __future__ import annotations

import sys
import time

from .colours import C, clear, color, no_color, pause, terminal_width
from .meta import __website__
from .modules import _module_audit_kind, module_about, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_secret_tools, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit server.conf",    "Graylog server.conf / graylog.conf"),
    ("2",  C.GREEN,   "Audit graylog.yml",    "enterprise / container YAML"),
    ("3",  C.GREEN,   "Audit JSON Export",    "inputs, streams, content packs, users"),
    ("4",  C.GREEN,   "Audit Pipeline Rule",  ".rule source"),
    ("5",  C.GREEN,   "Audit Reverse Proxy",  "nginx / Apache in front of Graylog"),
    ("6",  C.GREEN,   "Audit /etc/graylog",   "directory tree, modes, all configs"),
    ("7",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("8",  C.GREEN,   "Scan This Host",       "find configs locally (read-only)"),
    ("9",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("P",  C.CYAN,    "Secret Tools",         "password_secret / root hash check"),
    ("T",  C.MAGENTA, "Hardened Templates",   "server.conf, nginx, inputs, pipeline"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": lambda: _module_audit_kind("server"),
    "2": lambda: _module_audit_kind("yml"),
    "3": lambda: _module_audit_kind("export"),
    "4": lambda: _module_audit_kind("pipeline"),
    "5": lambda: _module_audit_kind("proxy"),
    "6": lambda: _module_audit_kind("tree"),
    "7": module_audit_root,
    "8": module_scan_local,
    "9": module_category_view,
    "P": module_secret_tools,
    "T": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
