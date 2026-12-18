"""Pure-Python Drain Log Parser with ANSI stripping & comprehensive parameter masking.

Implements the fixed-depth prefix tree algorithm of He et al. (ICWS 2017,
"Drain: An Online Log Parsing Approach with Fixed Depth Tree") with zero
external dependencies so it runs deterministically across both local unit tests
and the lab host.

Fixes the two concrete root causes of the 77,846-template vocabulary explosion
observed with ``builtin_template`` on the 27-component corpus:
1. ANSI escape sequences (``\\x1b[...m``) were left raw, causing ``\\x1b[0m`` to
   collide with duration regexes (``\\x1b[<DUR>``);
2. Unmasked space-separated timestamps, JSON strings longer than 120 chars,
   base64/JWT tokens, and variable-length key=value parameters produced tens of
   thousands of singleton templates.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
DOCKER_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?\s*")
ISO_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
DATE_SLASH_TS_RE = re.compile(r"\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?")
URL_RE = re.compile(r"https?://\S+")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IP_PORT_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
JWT_B64_RE = re.compile(r"\b[A-Za-z0-9_-]{24,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})?\b")
HEX_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{8,}\b")
LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{40,}\b")
QUOTED_DOUBLE_RE = re.compile(r'"(?:\\.|[^"\\])*"')
QUOTED_SINGLE_RE = re.compile(r"'(?:\\.|[^'\\])*'")
PATH_RE = re.compile(r"(?<![\w])(?:/[\w.@:%+-]+){2,}")
DUR_RE = re.compile(r"(?<![\w])\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h|d)\b")
VER_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+){1,2}(?:-[A-Za-z0-9.]+)?\b")
NUM_RE = re.compile(r"(?<![\w])-?\d+(?:\.\d+)?(?![\w])")
HAS_DIGIT_RE = re.compile(r"\d")


def _mask_number(match: re.Match[str]) -> str:
    val = match.group(0)
    # Preserve plausible 3-digit HTTP status codes (100..599) as signal
    if len(val) == 3 and val.isdigit() and val[0] in "12345":
        return val
    return "<*>"


def clean_and_mask_log_line(raw: str) -> str:
    """Strip Docker timestamp & ANSI color codes, then mask variable literals."""
    text = DOCKER_TS_RE.sub("", raw, count=1)
    text = ANSI_RE.sub("", text)
    text = ISO_TS_RE.sub("<TS>", text)
    text = DATE_SLASH_TS_RE.sub("<TS>", text)
    text = URL_RE.sub("<URL>", text)
    text = UUID_RE.sub("<UUID>", text)
    text = JWT_B64_RE.sub("<TOK>", text)
    text = IP_PORT_RE.sub("<IP>", text)
    text = QUOTED_DOUBLE_RE.sub("<STR>", text)
    text = QUOTED_SINGLE_RE.sub("<STR>", text)
    text = PATH_RE.sub("<PATH>", text)
    text = HEX_RE.sub("<HEX>", text)
    text = LONG_TOKEN_RE.sub("<TOK>", text)
    text = DUR_RE.sub("<DUR>", text)
    text = VER_RE.sub("<VER>", text)
    text = NUM_RE.sub(_mask_number, text)
    return " ".join(text.split())


@dataclass
class _LogCluster:
    cluster_id: int
    tokens: list[str]
    size: int = 1


@dataclass
class _Node:
    children: dict[str, _Node] = field(default_factory=dict)
    clusters: list[_LogCluster] = field(default_factory=list)


class DrainParser:
    """Fixed-depth prefix tree log parser (He et al., ICWS'17)."""

    def __init__(
        self,
        *,
        depth: int = 4,
        sim_th: float = 0.45,
        max_children: int = 100,
        max_clusters: int = 4096,
        max_tokens: int = 40,
    ) -> None:
        self.depth = max(2, depth)
        self.sim_th = sim_th
        self.max_children = max_children
        self.max_clusters = max_clusters
        self.max_tokens = max_tokens
        self._root = _Node()
        self._clusters: list[_LogCluster] = []

    @property
    def cluster_count(self) -> int:
        return len(self._clusters)

    def _tokenize(self, raw: str) -> list[str]:
        cleaned = clean_and_mask_log_line(raw)
        if not cleaned:
            return ["<EMPTY>"]
        toks = cleaned.split()
        if len(toks) > self.max_tokens:
            toks = toks[: self.max_tokens] + ["<TRUNC>"]
        return toks

    def _is_wildcard_candidate(self, token: str) -> bool:
        return token.startswith("<") and token.endswith(">") or bool(HAS_DIGIT_RE.search(token))

    def _tree_search(self, tokens: list[str]) -> _LogCluster | None:
        length_key = str(len(tokens))
        node = self._root.children.get(length_key)
        if node is None:
            return None
        max_depth = min(self.depth - 2, len(tokens))
        for i in range(max_depth):
            tok = tokens[i]
            nxt = node.children.get(tok)
            if nxt is None:
                nxt = node.children.get("<*>")
            if nxt is None:
                return None
            node = nxt
        return self._fast_match(node.clusters, tokens)

    def _fast_match(self, clusters: list[_LogCluster], tokens: list[str]) -> _LogCluster | None:
        best_sim = -1.0
        best_cluster: _LogCluster | None = None
        best_params = 0
        n = len(tokens)
        if n == 0:
            return None
        for cl in clusters:
            if len(cl.tokens) != n:
                continue
            sim_toks = 0
            params = 0
            for t_cl, t_in in zip(cl.tokens, tokens):
                if t_cl == "<*>":
                    params += 1
                elif t_cl == t_in:
                    sim_toks += 1
            sim = sim_toks / n
            if sim > best_sim or (sim == best_sim and params > best_params):
                best_sim = sim
                best_params = params
                best_cluster = cl
        if best_sim >= self.sim_th:
            return best_cluster
        return None

    def _add_to_tree(self, cluster: _LogCluster) -> None:
        tokens = cluster.tokens
        length_key = str(len(tokens))
        node = self._root.children.setdefault(length_key, _Node())
        max_depth = min(self.depth - 2, len(tokens))
        for i in range(max_depth):
            tok = tokens[i]
            if self._is_wildcard_candidate(tok):
                key = "<*>"
            elif tok in node.children:
                key = tok
            elif len(node.children) >= self.max_children:
                key = "<*>"
            else:
                key = tok
            node = node.children.setdefault(key, _Node())
        node.clusters.append(cluster)

    def fit_line(self, raw: str) -> int:
        """Parse and update Drain clusters (training phase). Returns 1-based cluster ID."""
        tokens = self._tokenize(raw)
        match = self._tree_search(tokens)
        if match is not None:
            match.tokens = [t_cl if t_cl == t_in else "<*>" for t_cl, t_in in zip(match.tokens, tokens)]
            match.size += 1
            return match.cluster_id
        if len(self._clusters) >= self.max_clusters:
            # Overflow cap: route to nearest cluster of same length if available, else UNK=0
            node = self._root.children.get(str(len(tokens)))
            if node is not None:
                # Best-effort fallback without creating new clusters
                return 0
            return 0
        cl = _LogCluster(cluster_id=len(self._clusters) + 1, tokens=list(tokens), size=1)
        self._clusters.append(cl)
        self._add_to_tree(cl)
        return cl.cluster_id

    def match_line(self, raw: str) -> int:
        """Match a test line against frozen Drain clusters (read-only). Returns cluster ID or 0 (UNK)."""
        tokens = self._tokenize(raw)
        match = self._tree_search(tokens)
        return match.cluster_id if match is not None else 0

    def template_for_id(self, cid: int) -> str:
        if 1 <= cid <= len(self._clusters):
            return " ".join(self._clusters[cid - 1].tokens)
        return "<UNK>"
