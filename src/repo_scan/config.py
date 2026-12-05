"""Configuration loading (TOML, via the stdlib ``tomllib``)."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .rules import ALL_RULE_NAMES

CONFIG_FILENAME = ".repo-scan.toml"
DEFAULT_MODEL = "grok-4.7"
DEFAULT_ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "localhost")


class ConfigError(ValueError):
    pass


@dataclass
class AllowEntry:
    path: str  # glob
    rule: str | None = None
    line: int | None = None


@dataclass
class Config:
    # scan
    max_file_size: int = 1_048_576
    respect_gitignore: bool = True
    # allow
    allow_paths: list[str] = field(default_factory=list)
    allow_patterns: list[re.Pattern[str]] = field(default_factory=list)
    allow_values: set[str] = field(default_factory=set)
    allow_rules: set[str] = field(default_factory=set)  # rules switched off entirely
    allow_email_domains: set[str] = field(default_factory=lambda: set(DEFAULT_ALLOWED_EMAIL_DOMAINS))
    allow_findings: list[AllowEntry] = field(default_factory=list)
    # deny
    deny_terms: list[str] = field(default_factory=list)
    deny_patterns: list[re.Pattern[str]] = field(default_factory=list)
    # gitleaks
    gitleaks_config: str | None = None  # path to a trusted gitleaks config; None = bundled default
    # grok
    grok_model: str | None = None
    grok_max_findings: int = 50
    grok_timeout: float = 60.0


def _str_list(table: dict, key: str, where: str) -> list[str]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}.{key} must be a list of strings")
    return value


def _regexes(items: list[str], where: str) -> list[re.Pattern[str]]:
    out = []
    for item in items:
        try:
            out.append(re.compile(item))
        except re.error as exc:
            raise ConfigError(f"{where}: invalid regex {item!r}: {exc}") from exc
    return out


def parse_config(data: dict) -> Config:
    cfg = Config()
    scan = data.get("scan", {})
    if "max_file_size" in scan:
        cfg.max_file_size = int(scan["max_file_size"])
    if "respect_gitignore" in scan:
        cfg.respect_gitignore = bool(scan["respect_gitignore"])

    allow = data.get("allow", {})
    cfg.allow_paths = _str_list(allow, "paths", "allow")
    cfg.allow_patterns = _regexes(_str_list(allow, "patterns", "allow.patterns"), "allow.patterns")
    cfg.allow_values = set(_str_list(allow, "values", "allow"))
    cfg.allow_rules = set(_str_list(allow, "rules", "allow"))
    unknown = cfg.allow_rules - set(ALL_RULE_NAMES)
    if unknown:
        raise ConfigError(f"allow.rules has unknown rule(s): {', '.join(sorted(unknown))}")
    if "email_domains" in allow:
        cfg.allow_email_domains |= {d.lower() for d in _str_list(allow, "email_domains", "allow")}
    for entry in allow.get("findings", []):
        if not isinstance(entry, dict) or "path" not in entry:
            raise ConfigError("each [[allow.findings]] entry needs a 'path'")
        cfg.allow_findings.append(AllowEntry(entry["path"], entry.get("rule"), entry.get("line")))

    deny = data.get("deny", {})
    cfg.deny_terms = _str_list(deny, "terms", "deny")
    cfg.deny_patterns = _regexes(_str_list(deny, "patterns", "deny"), "deny.patterns")

    gitleaks = data.get("gitleaks", {})
    if "config" in gitleaks:
        value = str(gitleaks["config"]).strip()
        cfg.gitleaks_config = value or None

    grok = data.get("grok", {})
    if "model" in grok:
        cfg.grok_model = str(grok["model"])
    if "max_findings" in grok:
        cfg.grok_max_findings = int(grok["max_findings"])
    if "timeout" in grok:
        cfg.grok_timeout = float(grok["timeout"])
    return cfg


def load_config(explicit: str | None, scan_root: Path) -> tuple[Config, Path | None]:
    """Load ``explicit`` if given, else ``<scan_root>/.repo-scan.toml`` if present, else defaults."""
    path: Path | None
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"config file not found: {explicit}")
    else:
        candidate = scan_root / CONFIG_FILENAME
        path = candidate if candidate.is_file() else None
    if path is None:
        return Config(), None
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc
    return parse_config(data), path
