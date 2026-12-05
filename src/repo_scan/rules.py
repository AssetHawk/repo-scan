"""Built-in detection rules.

Each rule is a regex plus an optional validator. ``group`` selects the capture group that holds the
sensitive value (0 = the whole match); that span is what gets masked.
"""

from __future__ import annotations

import gzip
import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Callable, Iterator

from .models import shannon_entropy


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    severity: str  # high | medium | low
    regex: re.Pattern[str]
    group: int = 0
    validator: Callable[[str, re.Match[str]], bool] | None = None


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    value: str
    rule: Rule


def _rx(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


# --- validators -------------------------------------------------------------------------------

_PLACEHOLDER_WORDS = (
    "changeme", "change_me", "example", "placeholder", "your_", "your-", "yourkey", "xxxx", "dummy",
    "sample", "redacted", "notasecret", "not-a-secret", "todo", "fixme", "insert", "replace",
    "<", ">", "***", "...", "none", "null", "undefined", "true", "false",
)


def _looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if value[0] in "$%{<([@" or "${" in value or "{{" in value:
        return True
    if any(w in low for w in _PLACEHOLDER_WORDS):
        return True
    if len(set(value)) <= 3:  # "aaaaaaaa", "00000000"
        return True
    return False


def _valid_secret_assignment(value: str, m: re.Match[str]) -> bool:
    if _looks_like_placeholder(value):
        return False
    if any(ch in value for ch in "()[]"):  # code expression, not a literal
        return False
    quoted = bool(m.group("q"))
    if quoted:
        return len(value) >= 8 and shannon_entropy(value) >= 2.5
    return len(value) >= 12 and shannon_entropy(value) >= 3.0


# RFC 1918 private ranges, link-local, and carrier-grade NAT (shared address space, used by many VPNs).
_PRIVATE_NETS = [
    ipaddress.ip_network((bytes(octets), prefix))
    for octets, prefix in (
        ((10, 0, 0, 0), 8),
        ((172, 16, 0, 0), 12),
        ((192, 168, 0, 0), 16),
        ((100, 64, 0, 0), 10),
        ((169, 254, 0, 0), 16),
    )
]


def _valid_private_ip(value: str, m: re.Match[str]) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in net for net in _PRIVATE_NETS)


_FILE_EXTENSIONS_NOT_TLDS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "css", "js", "ts", "tsx", "jsx", "json",
    "map", "woff", "woff2", "ttf", "eot", "mp4", "webm", "avif", "py", "md", "txt", "html", "yml", "yaml",
}


def _valid_email(value: str, m: re.Match[str]) -> bool:
    tld = value.rsplit(".", 1)[-1].lower()
    return tld not in _FILE_EXTENSIONS_NOT_TLDS


@lru_cache(maxsize=1)
def bip39_words() -> frozenset[str]:
    data = resources.files("repo_scan").joinpath("data/bip39_english.txt.gz").read_bytes()
    return frozenset(gzip.decompress(data).decode("ascii").split())


VALID_PHRASE_LENGTHS = (12, 15, 18, 21, 24)


def iter_bip39_runs(line: str) -> Iterator[tuple[int, int, str]]:
    """Yield (start, end, text) for runs of 12/15/18/21/24 consecutive BIP-39 words."""
    words = bip39_words()
    tokens = [(m.group(0), m.start(), m.end()) for m in re.finditer(r"[A-Za-z]+", line)]
    i = 0
    while i < len(tokens):
        if tokens[i][0].lower() not in words:
            i += 1
            continue
        j = i
        while j + 1 < len(tokens) and tokens[j + 1][0].lower() in words:
            # only treat as one run when separated by whitespace or commas
            sep = line[tokens[j][2] : tokens[j + 1][1]]
            if not re.fullmatch(r"[ ,\t]+", sep):
                break
            j += 1
        length = j - i + 1
        usable = max((n for n in VALID_PHRASE_LENGTHS if n <= length), default=0)
        if usable:
            yield tokens[i][1], tokens[i + usable - 1][2], line[tokens[i][1] : tokens[i + usable - 1][2]]
        i = j + 1


# --- rule table -------------------------------------------------------------------------------

_SECRET_NAME = (
    r"(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|passwd|pwd|private[_-]?key|priv[_-]?key|"
    r"access[_-]?key|auth[_-]?key|client[_-]?secret|credential|bearer)"
)

RULES: list[Rule] = [
    # Private keys
    Rule("private-key-header", "private-key", "high",
         _rx(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    Rule("wif-private-key", "private-key", "high",
         _rx(r"(?<![A-Za-z0-9])[5KL][1-9A-HJ-NP-Za-km-z]{50,51}(?![A-Za-z0-9])"),
         validator=lambda v, m: v[0] == "5" and len(v) == 51 or v[0] in "KL" and len(v) == 52),
    # Common API token formats
    Rule("aws-access-key-id", "api-token", "high", _rx(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("github-token", "api-token", "high",
         _rx(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    Rule("gitlab-token", "api-token", "high", _rx(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    Rule("slack-token", "api-token", "high", _rx(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    Rule("slack-webhook-url", "api-token", "high",
         _rx(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{10,}")),
    Rule("discord-webhook-url", "api-token", "high",
         _rx(r"discord(?:app)?\.com/api/webhooks/\d{6,}/[A-Za-z0-9_-]{20,}")),
    Rule("stripe-key", "api-token", "high", _rx(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    Rule("stripe-webhook-secret", "api-token", "high", _rx(r"\bwhsec_[A-Za-z0-9]{20,}")),
    Rule("google-api-key", "api-token", "high", _rx(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    Rule("openai-style-key", "api-token", "high", _rx(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}")),
    Rule("xai-api-key", "api-token", "high", _rx(r"\bxai-[A-Za-z0-9]{40,}")),
    Rule("sendgrid-key", "api-token", "high", _rx(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}")),
    Rule("npm-token", "api-token", "high", _rx(r"\bnpm_[A-Za-z0-9]{36}\b")),
    Rule("telegram-bot-token", "api-token", "high", _rx(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}")),
    Rule("jwt", "api-token", "medium",
         _rx(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    Rule("url-with-credentials", "secret-assignment", "high",
         _rx(r"\b[a-z][a-z0-9+.-]*://[^/\s:@\"'<>]+:([^/\s@\"'<>]{3,})@"), group=1,
         validator=lambda v, m: not _looks_like_placeholder(v)),
    # Secret-looking assignments
    Rule("secret-assignment", "secret-assignment", "high",
         _rx(r"(?i)\b[\w.-]*" + _SECRET_NAME + r"[\w.-]*[\"']?\s*(?::=|=>|[:=])\s*(?P<q>[\"'`]?)"
             r"(?P<val>[^\s\"'`,;]+)(?P=q)"),
         group=0),  # value handled specially in find_matches
    # Seed phrases / mnemonics
    Rule("seed-phrase-keyword", "seed-phrase", "high",
         _rx(r"(?i)(?:mnemonic|seed[ _-]?phrase|recovery[ _-]?phrase|secret[ _-]?recovery|wallet[ _-]?seed|"
             r"backup[ _-]?phrase)\W{0,12}((?:[a-z]{3,8}[ ,]+){11,23}[a-z]{3,8})"), group=1),
    # Private / internal hosts
    Rule("private-ip", "internal-host", "medium",
         _rx(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d]|\.\d)"), group=1, validator=_valid_private_ip),
    Rule("internal-hostname", "internal-host", "medium",
         _rx(r"(?i)(?<![\w./-])((?:[a-z0-9][a-z0-9-]*\.)+(?:internal|local|lan|corp|intranet|localdomain|"
             r"home\.arpa))(?![\w-]|\.\w)")),
    # Emails
    Rule("email", "email", "low",
         _rx(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"), validator=_valid_email),
]


def find_matches(line: str, disabled: frozenset[str] = frozenset()) -> list[Match]:
    """Run every enabled built-in rule over one line."""
    out: list[Match] = []
    for rule in RULES:
        if rule.name in disabled:
            continue
        for m in rule.regex.finditer(line):
            if rule.name == "secret-assignment":
                value = m.group("val")
                if not _valid_secret_assignment(value, m):
                    continue
                start, end = m.start("val"), m.end("val")
            else:
                value = m.group(rule.group)
                if value is None:
                    continue
                if rule.validator and not rule.validator(value, m):
                    continue
                start, end = m.start(rule.group), m.end(rule.group)
            out.append(Match(start, end, value, rule))
    if "seed-phrase-wordlist" not in disabled:
        for start, end, text in iter_bip39_runs(line):
            out.append(Match(start, end, text, SEED_WORDLIST_RULE))
    return _suppress_overlaps(out)


def _suppress_overlaps(matches: list[Match]) -> list[Match]:
    """Drop generic matches that are fully explained by a more specific one on the same line."""

    def contained(inner: Match, outer: Match) -> bool:
        return outer.start <= inner.start and inner.end <= outer.end

    def overlaps(a: Match, b: Match) -> bool:
        return a.start < b.end and b.start < a.end

    keep = []
    for m in matches:
        name = m.rule.name
        others = [o for o in matches if o is not m]
        if name == "secret-assignment" and any(
            contained(m, o) and o.rule.name != name for o in others
        ):
            continue
        if name == "email" and any(o.rule.name == "url-with-credentials" and overlaps(m, o) for o in others):
            continue
        if name == "internal-hostname" and any(
            o.rule.name == "email" and contained(m, o)
            and not any(u.rule.name == "url-with-credentials" and overlaps(o, u) for u in others)
            for o in others
        ):
            continue
        if name == "seed-phrase-keyword" and any(
            o.rule.name == "seed-phrase-wordlist" and overlaps(m, o) for o in others
        ):
            continue
        keep.append(m)
    return keep


SEED_WORDLIST_RULE = Rule(
    "seed-phrase-wordlist", "seed-phrase", "high", _rx(r"(?!x)x")  # matched by iter_bip39_runs, not by regex
)

ALL_RULE_NAMES = sorted({r.name for r in RULES} | {SEED_WORDLIST_RULE.name})
