"""Core data types and masking helpers."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field


def mask_value(value: str) -> str:
    """Mask a matched value. Short values are fully hidden; long ones keep 2 chars at each end."""
    if len(value) < 12:
        return "*" * max(len(value), 4)
    return value[:2] + "*" * 6 + value[-2:]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")


def scrub_long_tokens(text: str) -> str:
    """Mask long high-entropy tokens that no rule flagged (defence in depth for outbound text)."""

    def repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        return mask_value(tok) if shannon_entropy(tok) >= 3.5 else tok

    return _LONG_TOKEN.sub(repl, text)


_MED_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_ASSIGNED_VALUE = re.compile(r"""([=:])(\s*["']?)([^\s"'`,;]{8,})""")


def remask_untrusted_snippet(text: str) -> str:
    """Re-mask a snippet that may still contain raw secrets (e.g. a gitleaks Match).

    Built-in findings are masked before they get here. gitleaks findings rely on
    ``--redact``; this is a second pass in case an old or unusual build ignored it.
    """
    if not text:
        return text
    text = scrub_long_tokens(text)

    def mask_tok(m: re.Match[str]) -> str:
        tok = m.group(0)
        if "*" in tok or "REDACTED" in tok.upper():
            return tok
        return mask_value(tok) if shannon_entropy(tok) >= 3.0 else tok

    text = _MED_TOKEN.sub(mask_tok, text)

    def mask_assigned(m: re.Match[str]) -> str:
        val = m.group(3)
        if "*" in val or "REDACTED" in val.upper():
            return m.group(0)
        return m.group(1) + m.group(2) + mask_value(val)

    return _ASSIGNED_VALUE.sub(mask_assigned, text)


@dataclass
class Finding:
    path: str
    line: int
    column: int
    rule: str
    category: str
    severity: str
    masked: str
    snippet: str
    source: str = "builtin"  # "builtin" or "gitleaks"
    # Raw matched value. Never serialised, never printed unless --show-values is given.
    raw: str = field(default="", repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "rule": self.rule,
            "category": self.category,
            "severity": self.severity,
            "masked": self.masked,
            "snippet": self.snippet,
            "source": self.source,
        }


@dataclass
class ScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
