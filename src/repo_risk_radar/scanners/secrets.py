from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from repo_risk_radar.models import Finding

MAX_FILE_BYTES = 512 * 1024
MAX_FINDINGS_PER_FILE = 5

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tmp-tests",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "vendor",
}

TEXT_SUFFIXES = {
    "",
    ".cfg",
    ".conf",
    ".env",
    ".ini",
    ".json",
    ".md",
    ".ps1",
    ".py",
    ".rb",
    ".sh",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".yaml",
    ".yml",
    ".js",
    ".jsx",
}

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"
)
AWS_ACCESS_KEY_RE = re.compile(r"\bA(?:KIA|SIA)[0-9A-Z]{16}\b")
GITHUB_TOKEN_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")
GENERIC_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret|token)\b"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{20,})['\"]?"
)

PLACEHOLDER_WORDS = {
    "changeme",
    "dummy",
    "example",
    "fake",
    "placeholder",
    "sample",
    "test",
    "todo",
}


def scan_for_secrets(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in _candidate_files(root):
        rel_path = path.relative_to(root).as_posix()
        file_findings = _scan_file(path, rel_path)
        findings.extend(file_findings[:MAX_FINDINGS_PER_FILE])
    return findings


def _scan_file(path: Path, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    text = _read_text(path)
    for line_number, line in enumerate(text.splitlines(), start=1):
        if PRIVATE_KEY_RE.search(line):
            findings.append(
                Finding(
                    rule_id="SEC001",
                    title="Private key material may be committed",
                    severity="high",
                    path=rel_path,
                    line=line_number,
                    message="This line looks like the start of a private key block.",
                    recommendation="Remove the key from the repository, rotate it, and load secrets from a secret manager.",
                )
            )
        if AWS_ACCESS_KEY_RE.search(line) or GITHUB_TOKEN_RE.search(line):
            findings.append(
                Finding(
                    rule_id="SEC002",
                    title="Cloud or platform access key may be committed",
                    severity="high",
                    path=rel_path,
                    line=line_number,
                    message="This line contains a token pattern used by cloud or platform credentials.",
                    recommendation="Remove the credential, rotate it, and replace it with environment-based configuration.",
                )
            )
        generic_match = GENERIC_SECRET_RE.search(line)
        if generic_match and not _looks_like_placeholder(line, generic_match.group(2)):
            findings.append(
                Finding(
                    rule_id="SEC003",
                    title="Token-like assignment may contain a secret",
                    severity="medium",
                    path=rel_path,
                    line=line_number,
                    message="This assignment contains a long token-like value.",
                    recommendation="Confirm whether this is a real secret. If so, rotate it and move it out of source control.",
                )
            )
    return findings


def _candidate_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file() or _is_ignored(path, root):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        yield path


def _is_ignored(path: Path, root: Path) -> bool:
    rel_parts = path.relative_to(root).parts
    return any(part in IGNORED_DIRS for part in rel_parts)


def _looks_like_placeholder(line: str, value: str) -> bool:
    lowered = f"{line} {value}".lower()
    if "${" in lowered or "<" in lowered or "your_" in lowered or "replace_me" in lowered:
        return True
    return any(word in lowered for word in PLACEHOLDER_WORDS)


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return path.read_text(encoding="utf-8", errors="ignore")
