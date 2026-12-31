from __future__ import annotations

import ipaddress
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .secret_masking import mk

# ═══════════════════════════════════════════════════════════════
# NETWORK / FILESYSTEM HELPERS
# ═══════════════════════════════════════════════════════════════

_WORLD_WRITABLE_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm",
                                         "/var/crash", "/var/spool/uucppublic")


def ip_or_none(s: str) -> Optional[Any]:
    try:
        return ipaddress.ip_address(str(s).strip().strip('"').strip("[]"))
    except ValueError:
        return None


def net_or_none(s: str, strict: bool = False) -> Optional[Any]:
    try:
        return ipaddress.ip_network(str(s).strip().strip('"'), strict=strict)
    except ValueError:
        return None


def trusted_dns() -> List[Any]:
    out = []
    for t in re.split(r"[,\s]+", str(CONFIG.get("trusted_dns", "") or "")):
        ip = ip_or_none(t)
        if ip is not None:
            out.append(ip)
    return out


def is_external_ip(ip: Any) -> bool:
    """True for globally routable addresses not in the trusted DNS list."""
    if ip is None:
        return False
    if ip in trusted_dns():
        return False
    try:
        return bool(ip.is_global) and not ip.is_multicast
    except AttributeError:
        return False


def is_loopback_host(h: str) -> bool:
    h = str(h or "").strip().strip("[]")
    if h in ("localhost", "ip6-localhost", ""):
        return h != ""
    ip = ip_or_none(h)
    return bool(ip is not None and ip.is_loopback)


def in_temp_dir(path: str) -> bool:
    p = os.path.normpath(str(path or ""))
    return any(p == d or p.startswith(d + "/") for d in _WORLD_WRITABLE_DIRS)


def resolve(path: str, root: Optional[str], base: Optional[str] = None) -> Path:
    """Map an in-config absolute path onto an offline root (or base dir for relative)."""
    p = str(path or "").strip().strip('"').strip("'")
    if not os.path.isabs(p):
        return Path(base or ".") / p
    if root and root not in ("", "/"):
        return Path(root) / p.lstrip("/")
    return Path(p)


def mode_of(p: Path) -> Optional[int]:
    try:
        return p.lstat().st_mode
    except OSError:
        return None


def world_writable(p: Path) -> bool:
    m = mode_of(p)
    if m is None or stat.S_ISLNK(m):
        return False
    if stat.S_ISDIR(m) and (m & stat.S_ISVTX):
        return False
    return bool(m & stat.S_IWOTH)


def world_readable(p: Path) -> bool:
    m = mode_of(p)
    return bool(m is not None and (m & stat.S_IROTH))


def unsafe_location(path: str, root: Optional[str], base: Optional[str] = None) -> Tuple[bool, str]:
    """Check if a referenced path is relative, under a temp dir, or (dir/file) world-writable."""
    raw = str(path or "").strip().strip('"')
    if not raw:
        return False, ""
    if not os.path.isabs(raw):
        return True, "relative path"
    if in_temp_dir(raw):
        return True, "world-writable temp directory"
    rp = resolve(raw, root, base)
    if world_writable(rp):
        return True, f"file is world-writable ({oct((mode_of(rp) or 0) & 0o777)})"
    parent = rp.parent
    if world_writable(parent):
        return True, f"parent dir is world-writable ({oct((mode_of(parent) or 0) & 0o777)})"
    return False, ""


def read_text(p: Path) -> Tuple[Optional[str], str]:
    try:
        size = p.stat().st_size
        if size > int(CONFIG.get("max_file_size", 4194304)):
            return None, f"file too large ({size:,} bytes)"
        return p.read_text(encoding="utf-8", errors="replace"), ""
    except FileNotFoundError:
        return None, "not found"
    except PermissionError:
        return None, "permission denied"
    except OSError as e:
        return None, str(e)


def file_checks(p: Path, text: str, has_secret: bool) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    m = mode_of(p)
    if m is None:
        return out
    perms = oct(m & 0o777)
    if world_writable(p):
        out.append(mk("GEN-001", str(p), 0, f"mode {perms}"))
    if has_secret and world_readable(p):
        out.append(mk("GEN-002", str(p), 0, f"mode {perms}"))
    return out


def range_size(a: Any, b: Any) -> int:
    return int(b) - int(a) + 1 if int(b) >= int(a) else 0


def parse_duration(s: str) -> Optional[int]:
    """Parse seconds or dnsmasq-style 12h / 7d / 30m / infinite."""
    s = str(s or "").strip().lower().rstrip(";")
    if s in ("infinite", "infinity", "unlimited", "4294967295", "0xffffffff"):
        return -1
    m = re.fullmatch(r"(\d+)\s*([smhdw]?)", s)
    if not m:
        return None
    mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    return int(m.group(1)) * mult


def human_secs(n: Optional[int]) -> str:
    if n is None:
        return "?"
    if n < 0:
        return "infinite"
    for unit, sz in (("d", 86400), ("h", 3600), ("m", 60)):
        if n >= sz and n % sz == 0:
            return f"{n // sz}{unit}"
    return f"{n}s"


def b64_len(s: str) -> int:
    import base64
    try:
        return len(base64.b64decode(s.strip().strip('"') + "=" * (-len(s.strip().strip('"')) % 4)))
    except (ValueError, TypeError):
        return len(s)
