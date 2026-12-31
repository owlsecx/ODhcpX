from __future__ import annotations

from typing import Iterable, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# BRACE-BLOCK TOKENIZER / PARSER (ISC dhcpd + radvd)
# ═══════════════════════════════════════════════════════════════

_PUNCT = set("{};,()")


def tokenize_braced(text: str) -> List[Tuple[str, int]]:
    """Tokenise dhcpd/radvd syntax: '#' comments, quoted strings, punctuation."""
    toks: List[Tuple[str, int]] = []
    i, n, line = 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1; i += 1; continue
        if ch.isspace():
            i += 1; continue
        if ch == "#" or (ch == "/" and text[i:i + 2] == "//"):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and text[i:i + 2] == "/*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += text.count("\n", i, j); i = j; continue
        if ch == '"':
            j, buf, start_line = i + 1, ['"'], line
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2]); j += 2; continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j]); j += 1
            buf.append('"')
            toks.append(("".join(buf), start_line)); i = j + 1; continue
        if ch in _PUNCT:
            toks.append((ch, line)); i += 1; continue
        j = i
        while j < n and not text[j].isspace() and text[j] not in _PUNCT and text[j] != '"' \
                and text[j] != "#":
            j += 1
        toks.append((text[i:j], line)); i = j
    return toks


def unq(s: str) -> str:
    s = str(s)
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


class Node:
    """A statement or block: tokens, line number, children (None for plain statements)."""
    __slots__ = ("t", "line", "kids", "parent", "file")

    def __init__(self, t: List[str], line: int, kids: Optional[List["Node"]] = None,
                 file: str = "") -> None:
        self.t = t
        self.line = line
        self.kids = kids
        self.parent: Optional[Node] = None
        self.file = file

    @property
    def kw(self) -> str:
        return self.t[0].lower() if self.t else ""

    def arg(self, i: int, default: str = "") -> str:
        return unq(self.t[i]) if len(self.t) > i else default

    def text(self) -> str:
        out = ""
        for tok in self.t:
            if tok in ",)" or out.endswith("("):
                out += tok
            else:
                out += ("" if not out else " ") + tok
        return out

    def ancestors(self) -> List["Node"]:
        out, p = [], self.parent
        while p is not None:
            out.append(p); p = p.parent
        return out

    def find(self, kw: str) -> List["Node"]:
        return [k for k in (self.kids or []) if k.kw == kw]

    def first(self, kw: str) -> Optional["Node"]:
        f = self.find(kw)
        return f[0] if f else None

    def __repr__(self) -> str:
        return f"Node({self.text()!r}, line={self.line})"


def parse_braced(text: str, file: str = "") -> Tuple[List[Node], List[str]]:
    """Parse into a tree of Nodes. Returns (top-level nodes, parse warnings)."""
    toks = tokenize_braced(text)
    root: List[Node] = []
    stack: List[Node] = []
    cur: List[str] = []
    cur_line = 0
    warnings: List[str] = []

    def container() -> List[Node]:
        return stack[-1].kids if stack else root  # type: ignore[return-value]

    for tok, line in toks:
        if not cur and tok not in "{};":
            cur_line = line
        if tok == ";":
            if cur:
                nd = Node(cur, cur_line, None, file)
                nd.parent = stack[-1] if stack else None
                container().append(nd)
            cur = []
        elif tok == "{":
            nd = Node(cur or ["<anon>"], cur_line or line, [], file)
            nd.parent = stack[-1] if stack else None
            container().append(nd)
            stack.append(nd)
            cur = []
        elif tok == "}":
            if cur:
                nd = Node(cur, cur_line, None, file)
                nd.parent = stack[-1] if stack else None
                container().append(nd)
                cur = []
            if stack:
                stack.pop()
            else:
                warnings.append(f"line {line}: unbalanced '}}'")
        else:
            cur.append(tok)
    if cur:
        warnings.append(f"line {cur_line}: statement without terminating ';'")
        nd = Node(cur, cur_line, None, file)
        nd.parent = stack[-1] if stack else None
        container().append(nd)
    if stack:
        warnings.append(f"{len(stack)} unclosed block(s), first at line {stack[0].line}")
    return root, warnings


def walk(nodes: Iterable[Node]) -> Iterable[Node]:
    for n in nodes:
        yield n
        if n.kids:
            yield from walk(n.kids)


def _graft(nodes: List[Node], parent: Optional[Node]) -> None:
    for n in nodes:
        n.parent = parent
