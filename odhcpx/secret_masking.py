from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .rule_catalog import rule_meta

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING
# ═══════════════════════════════════════════════════════════════

_SECRET_PATTERNS: List[re.Pattern] = [
    re.compile(r'(?i)(\bsecret\s+)("?)([^";\s]+)("?)'),
    re.compile(r'(?i)("(?:password|secret|passwd|token|key)"\s*:\s*")([^"]*)(")'),
    re.compile(r'(?i)(\b(?:password|passwd|secret|token)\s*=\s*)(\S+)'),
]


def mask_secrets(text: str) -> str:
    """Replace any secret-looking values with a fixed mask."""
    if not text:
        return text
    out = _SECRET_PATTERNS[0].sub(lambda m: m.group(1) + m.group(2) + "****" + m.group(4), text)
    out = _SECRET_PATTERNS[1].sub(lambda m: m.group(1) + "****" + m.group(3), out)
    out = _SECRET_PATTERNS[2].sub(lambda m: m.group(1) + "****", out)
    return out


def mk(rid: str, file: str, line: int = 0, evidence: str = "", detail: str = "",
       severity: Optional[str] = None) -> Dict[str, Any]:
    """Build a finding from the rule catalog (evidence always masked)."""
    m = rule_meta(rid)
    return {
        "rule": rid, "server": m["server"], "severity": severity or m["severity"],
        "title": m["title"], "cwe": m["cwe"], "mitre": m["mitre"],
        "file": file, "line": int(line or 0),
        "evidence": mask_secrets(str(evidence))[:240],
        "detail": mask_secrets(detail) if detail else m["description"],
        "fix": m["fix"],
    }
