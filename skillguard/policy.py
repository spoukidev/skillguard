"""Policy configuration loader (.skillguard.json) for custom rules & suppressions."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from skillguard.models import Finding, Severity

DEFAULT_POLICY_FILENAMES = (".skillguard.json", "skillguard.policy.json")


@dataclass
class CustomPatternRule:
    rule_id: str
    title: str
    pattern: str
    severity: Severity = Severity.HIGH
    category: str = "custom"
    remediation: str = "Review this match against your organization's agent security policy."


@dataclass
class PolicyConfig:
    disabled_rules: set[str] = field(default_factory=set)
    ignore_paths: list[str] = field(default_factory=list)
    allowlisted_domains: set[str] = field(default_factory=set)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    fail_on: Severity | None = None
    custom_rules: list[CustomPatternRule] = field(default_factory=list)

    def is_path_ignored(self, rel_path: str) -> bool:
        posix = rel_path.replace("\\", "/")
        for pattern in self.ignore_paths:
            if fnmatch.fnmatch(posix, pattern) or fnmatch.fnmatch(posix, f"*/{pattern}"):
                return True
        return False

    def is_rule_disabled(self, rule_id: str) -> bool:
        return rule_id.upper() in self.disabled_rules

    def apply_to_findings(self, findings: list[Finding]) -> tuple[list[Finding], int]:
        kept: list[Finding] = []
        suppressed = 0
        for finding in findings:
            if self.is_rule_disabled(finding.rule_id):
                suppressed += 1
                continue
            override = self.severity_overrides.get(finding.rule_id.upper())
            if override is not None:
                finding.severity = override
            kept.append(finding)
        return kept, suppressed


def load_policy(root: Path, explicit_path: Path | None = None) -> PolicyConfig:
    """Load policy from explicit path or auto-discovered .skillguard.json in root."""
    policy_path: Path | None = None
    if explicit_path is not None:
        if not explicit_path.exists():
            raise FileNotFoundError(f"Policy file not found: {explicit_path}")
        policy_path = explicit_path
    else:
        search_dir = root if root.is_dir() else root.parent
        for name in DEFAULT_POLICY_FILENAMES:
            candidate = search_dir / name
            if candidate.is_file():
                policy_path = candidate
                break

    if policy_path is None:
        return PolicyConfig()

    data: dict[str, Any] = json.loads(policy_path.read_text(encoding="utf-8"))
    disabled = {str(r).upper() for r in data.get("disabled_rules", [])}
    ignore_paths = [str(p) for p in data.get("ignore_paths", [])]
    allowlisted_domains = {str(d).lower().strip() for d in data.get("allowlisted_domains", [])}

    overrides: dict[str, Severity] = {}
    for rule_id, sev in data.get("severity_overrides", {}).items():
        overrides[str(rule_id).upper()] = Severity.from_str(str(sev))

    fail_on_raw = data.get("fail_on")
    fail_on = Severity.from_str(str(fail_on_raw)) if fail_on_raw else None

    custom_rules: list[CustomPatternRule] = []
    for item in data.get("custom_rules", []):
        custom_rules.append(
            CustomPatternRule(
                rule_id=str(item["rule_id"]).upper(),
                title=str(item.get("title", "Custom policy rule match")),
                pattern=str(item["pattern"]),
                severity=Severity.from_str(str(item.get("severity", "high"))),
                category=str(item.get("category", "custom")),
                remediation=str(
                    item.get(
                        "remediation",
                        "Review this match against your organization's agent security policy.",
                    )
                ),
            )
        )

    return PolicyConfig(
        disabled_rules=disabled,
        ignore_paths=ignore_paths,
        allowlisted_domains=allowlisted_domains,
        severity_overrides=overrides,
        fail_on=fail_on,
        custom_rules=custom_rules,
    )


def default_policy_template() -> dict[str, Any]:
    """Return a clean starter .skillguard.json policy."""
    return {
        "fail_on": "high",
        "disabled_rules": [],
        "ignore_paths": [
            "tests/**",
            "examples/**",
        ],
        "allowlisted_domains": [
            "github.com",
            "docs.python.org",
            "pypi.org",
        ],
        "severity_overrides": {},
        "custom_rules": [
            {
                "rule_id": "SG901",
                "title": "Internal corporate domain referenced in agent skill",
                "pattern": "corp\\.internal\\.example",
                "severity": "medium",
                "category": "custom",
                "remediation": "Remove internal-only endpoints from shareable agent skills.",
            }
        ],
    }
