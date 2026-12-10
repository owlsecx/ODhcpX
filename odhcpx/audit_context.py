from __future__ import annotations

from typing import Any, Dict, Optional

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# AUDIT CONTEXT
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Per-run options shared by all auditors."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root = root
        self.wide = int(CONFIG.get("wide_range", 4096))
        self.long_lease = int(CONFIG.get("long_lease", 604800))
        self.max_depth = int(CONFIG.get("max_depth", 6))


def new_result(server: str, path: str) -> Dict[str, Any]:
    return {"server": server, "file": path, "findings": [], "stats": {},
            "includes": [], "errors": []}
