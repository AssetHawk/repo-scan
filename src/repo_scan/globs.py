"""Glob and .gitignore pattern matching (stdlib only)."""

from __future__ import annotations

import re
from pathlib import PurePosixPath


def glob_to_regex(pattern: str) -> str:
    """Translate a glob with ``**`` support to a regex body (no anchors)."""
    i, n = 0, len(pattern)
    out: list[str] = []
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern[i : i + 2] == "**":
                i += 2
                if pattern[i : i + 1] == "/":
                    i += 1
                    out.append("(?:.*/)?")
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 2)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = pattern[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def path_matches(path: str, pattern: str) -> bool:
    """Match a repo-relative posix path against a glob. A pattern without ``/`` matches any basename."""
    pattern = pattern.strip()
    if not pattern:
        return False
    if pattern.endswith("/"):
        pattern += "**"
    if "/" not in pattern:
        pattern = "**/" + pattern
    pattern = pattern.lstrip("/")
    return re.fullmatch(glob_to_regex(pattern), path) is not None


class GitIgnore:
    """A small .gitignore implementation: nested files, negation, anchoring, dir-only rules."""

    def __init__(self) -> None:
        # (base_dir, regex, negated, dir_only)
        self._rules: list[tuple[str, re.Pattern[str], bool, bool]] = []

    def add_file(self, base_dir: str, text: str) -> None:
        for raw in text.splitlines():
            line = raw.rstrip("\r")
            if not line.strip() or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:]
            line = line.rstrip(" ") if not line.endswith("\\ ") else line
            dir_only = line.endswith("/")
            line = line.rstrip("/")
            if not line:
                continue
            anchored = "/" in line
            line = line.lstrip("/")
            body = glob_to_regex(line)
            rx = re.compile(("" if anchored else "(?:.*/)?") + body + r"(?:/.*)?")
            self._rules.append((base_dir, rx, negated, dir_only))

    def is_ignored(self, rel_path: str, is_dir: bool) -> bool:
        ignored = False
        for base, rx, negated, dir_only in self._rules:
            if base:
                if not rel_path.startswith(base + "/"):
                    continue
                sub = rel_path[len(base) + 1 :]
            else:
                sub = rel_path
            if dir_only and not is_dir:
                # A dir-only rule can still ignore files *inside* the directory.
                parts = PurePosixPath(sub).parts
                if len(parts) < 2:
                    continue
                if not any(rx.fullmatch("/".join(parts[: k + 1])) for k in range(len(parts) - 1)):
                    continue
                ignored = not negated
                continue
            if rx.fullmatch(sub):
                ignored = not negated
        return ignored
