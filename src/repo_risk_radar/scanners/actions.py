from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml

from repo_risk_radar.models import Finding

SHA_RE = re.compile(r"^[a-fA-F0-9]{40}$")
REMOTE_PIPE_RE = re.compile(
    r"\b(curl|wget)\b.+\|\s*(bash|sh|python|python3|ruby|perl|pwsh|powershell)\b",
    re.IGNORECASE,
)


def scan_github_actions(root: Path) -> list[Finding]:
    workflows_dir = root / ".github" / "workflows"
    if not workflows_dir.exists():
        return []

    findings: list[Finding] = []
    for workflow in sorted(_workflow_files(workflows_dir)):
        rel_path = _relative(root, workflow)
        text = _read_text(workflow)
        data = _load_yaml(text)

        if not isinstance(data, dict):
            continue

        permissions = data.get("permissions")
        if permissions is None:
            findings.append(
                Finding(
                    rule_id="GHA001",
                    title="Workflow permissions are not declared",
                    severity="medium",
                    path=rel_path,
                    message="This workflow does not set explicit token permissions.",
                    recommendation="Add least-privilege permissions at the workflow or job level.",
                )
            )
        elif _is_write_all(permissions):
            findings.append(
                Finding(
                    rule_id="GHA002",
                    title="Workflow requests write-all permissions",
                    severity="high",
                    path=rel_path,
                    line=_find_line(text, r"permissions\s*:\s*write-all"),
                    message="This workflow grants broad write access to the GitHub token.",
                    recommendation="Replace write-all with the narrow scopes needed by each job.",
                )
            )

        if _uses_pull_request_target(data, text):
            findings.append(
                Finding(
                    rule_id="GHA003",
                    title="pull_request_target workflow trigger is used",
                    severity="high",
                    path=rel_path,
                    line=_find_line(text, r"pull_request_target"),
                    message="This workflow runs in a privileged context for pull request events.",
                    recommendation="Use pull_request when possible, or carefully isolate untrusted code checkout and script execution.",
                )
            )

        for job_name, job in _jobs(data):
            job_permissions = job.get("permissions")
            if _is_write_all(job_permissions):
                findings.append(
                    Finding(
                        rule_id="GHA002",
                        title="Job requests write-all permissions",
                        severity="high",
                        path=rel_path,
                        line=_find_line(text, r"permissions\s*:\s*write-all"),
                        message=f"Job '{job_name}' grants broad write access to the GitHub token.",
                        recommendation="Replace write-all with the narrow scopes needed by this job.",
                    )
                )

            for step in _steps(job):
                uses = step.get("uses")
                if isinstance(uses, str) and _is_unpinned_action_ref(uses):
                    findings.append(
                        Finding(
                            rule_id="GHA004",
                            title="Action reference is not pinned to a commit SHA",
                            severity="medium",
                            path=rel_path,
                            line=_find_line(text, re.escape(uses)),
                            message=f"Action reference '{uses}' is mutable or missing a commit SHA.",
                            recommendation="Pin third-party actions to a reviewed 40-character commit SHA.",
                        )
                    )

                run = step.get("run")
                if isinstance(run, str) and REMOTE_PIPE_RE.search(run):
                    findings.append(
                        Finding(
                            rule_id="GHA005",
                            title="Shell command pipes remote code to an interpreter",
                            severity="medium",
                            path=rel_path,
                            line=_find_line(text, r"\b(curl|wget)\b.+\|"),
                            message="A workflow step downloads remote content and executes it directly.",
                            recommendation="Download, verify, and execute pinned artifacts instead of piping remote code into an interpreter.",
                        )
                    )

    return findings


def _workflow_files(workflows_dir: Path) -> Iterable[Path]:
    yield from workflows_dir.glob("*.yml")
    yield from workflows_dir.glob("*.yaml")


def _load_yaml(text: str) -> Any:
    try:
        return yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return {}


def _jobs(data: dict[str, Any]) -> Iterable[tuple[str, dict[str, Any]]]:
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return []
    return (
        (str(name), job)
        for name, job in jobs.items()
        if isinstance(job, dict)
    )


def _steps(job: dict[str, Any]) -> Iterable[dict[str, Any]]:
    steps = job.get("steps")
    if not isinstance(steps, list):
        return []
    return (step for step in steps if isinstance(step, dict))


def _is_write_all(permissions: Any) -> bool:
    return isinstance(permissions, str) and permissions.strip().lower() == "write-all"


def _uses_pull_request_target(data: dict[str, Any], text: str) -> bool:
    trigger = data.get("on", data.get(True))
    if isinstance(trigger, str):
        return trigger == "pull_request_target"
    if isinstance(trigger, list):
        return "pull_request_target" in trigger
    if isinstance(trigger, dict):
        return "pull_request_target" in trigger
    return "pull_request_target" in text


def _is_unpinned_action_ref(uses: str) -> bool:
    if uses.startswith("./") or uses.startswith("../") or uses.startswith("docker://"):
        return False
    if "@" not in uses:
        return True
    _, ref = uses.rsplit("@", 1)
    return not SHA_RE.match(ref)


def _find_line(text: str, pattern: str) -> int | None:
    regex = re.compile(pattern, re.IGNORECASE)
    for line_number, line in enumerate(text.splitlines(), start=1):
        if regex.search(line):
            return line_number
    return None


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return path.read_text(encoding="utf-8", errors="ignore")


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()
