"""Walk a directory tree and scan text files line by line."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterator

from .config import Config
from .globs import GitIgnore, path_matches
from .models import Finding, ScanStats, mask_value, scrub_long_tokens
from .rules import Match, Rule, find_matches

ALWAYS_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache",
}
INLINE_ALLOW = re.compile(r"repo-scan:\s*allow")
SNIPPET_WIDTH = 160


def walk_files(root: Path, cfg: Config, stats: ScanStats) -> Iterator[tuple[str, Path]]:
    """Yield (posix relative path, absolute path) for each candidate file."""
    gi = GitIgnore()
    root = root.resolve()
    if root.is_file():
        yield root.name, root
        return

    def load_ignore(dirpath: Path, rel: str) -> None:
        f = dirpath / ".gitignore"
        if cfg.respect_gitignore and f.is_file():
            try:
                gi.add_file(rel, f.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass

    load_ignore(root, "")
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        if rel_dir:
            load_ignore(Path(dirpath), rel_dir)
        kept = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in ALWAYS_SKIP_DIRS or os.path.islink(os.path.join(dirpath, d)):
                continue
            if cfg.respect_gitignore and gi.is_ignored(rel, True):
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = Path(dirpath) / name
            if full.is_symlink():
                stats.files_skipped += 1
                continue
            if cfg.respect_gitignore and gi.is_ignored(rel, False):
                continue
            yield rel, full


def _read_text(path: Path, cfg: Config) -> str | None:
    try:
        if path.stat().st_size > cfg.max_file_size:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def _deny_matches(line: str, cfg: Config) -> list[Match]:
    out: list[Match] = []
    for term in cfg.deny_terms:
        if not term.strip():
            continue
        pat = re.escape(term)
        if term[0].isalnum():
            pat = r"(?<!\w)" + pat
        if term[-1].isalnum():
            pat += r"(?!\w)"
        rule = Rule("deny-term", "deny-list", "high", re.compile(pat))
        for m in re.finditer(pat, line, re.IGNORECASE):
            out.append(Match(m.start(), m.end(), m.group(0), rule))
    for rx in cfg.deny_patterns:
        rule = Rule("deny-pattern", "deny-list", "high", rx)
        for m in rx.finditer(line):
            if m.end() > m.start():
                out.append(Match(m.start(), m.end(), m.group(0), rule))
    return out


def _is_allowed(rel: str, lineno: int, match: Match, cfg: Config) -> bool:
    rule = match.rule.name
    if rule in cfg.allow_rules:
        return True
    if any(path_matches(rel, p) for p in cfg.allow_paths):
        return True
    for e in cfg.allow_findings:
        if path_matches(rel, e.path) and e.rule in (None, rule) and e.line in (None, lineno):
            return True
    if match.value in cfg.allow_values:
        return True
    if any(rx.search(match.value) for rx in cfg.allow_patterns):
        return True
    if rule == "email":
        domain = match.value.rsplit("@", 1)[-1].lower()
        if domain in cfg.allow_email_domains:
            return True
    return False


def mask_line(line: str, matches: list[Match], show_values: bool = False) -> str:
    """Return the line with every matched span masked, trimmed around the first match."""
    spans = sorted((m.start, m.end) for m in matches)
    merged: list[list[int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, pos = [], 0
    for s, e in merged:
        out.append(line[pos:s])
        out.append(line[s:e] if show_values else mask_value(line[s:e]))
        pos = e
    out.append(line[pos:])
    text = "".join(out)
    if not show_values:
        text = scrub_long_tokens(text)
    text = text.strip()
    if len(text) > SNIPPET_WIDTH:
        first = text.find("*")
        start = max(0, (first if first >= 0 else 0) - SNIPPET_WIDTH // 2)
        text = ("…" if start else "") + text[start : start + SNIPPET_WIDTH] + "…"
    return text


def scan_text(rel: str, text: str, cfg: Config, show_values: bool = False) -> list[Finding]:
    disabled = frozenset(cfg.allow_rules)
    findings: list[Finding] = []
    for lineno, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if not line or INLINE_ALLOW.search(line):
            continue
        matches = find_matches(line, disabled) + _deny_matches(line, cfg)
        matches = [m for m in matches if not _is_allowed(rel, lineno, m, cfg)]
        if not matches:
            continue
        snippet = mask_line(line, matches, show_values)
        seen: set[tuple[str, int, int]] = set()
        for m in sorted(matches, key=lambda x: (x.start, x.rule.name)):
            key = (m.rule.name, m.start, m.end)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    path=rel, line=lineno, column=m.start + 1, rule=m.rule.name,
                    category=m.rule.category, severity=m.rule.severity,
                    masked=m.value if show_values else mask_value(m.value),
                    snippet=snippet, raw=m.value,
                )
            )
    return findings


def scan_path(root: Path, cfg: Config, show_values: bool = False) -> tuple[list[Finding], ScanStats]:
    stats = ScanStats()
    findings: list[Finding] = []
    for rel, full in walk_files(root, cfg, stats):
        text = _read_text(full, cfg)
        if text is None:
            stats.files_skipped += 1
            continue
        stats.files_scanned += 1
        findings.extend(scan_text(rel, text, cfg, show_values))
    findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule))
    return findings, stats


def visible_paths(root: Path, cfg: Config) -> set[str]:
    """Repo-relative paths repo-scan would consider (honours .gitignore and always-skipped dirs)."""
    return {rel for rel, _ in walk_files(root, cfg, ScanStats())}
