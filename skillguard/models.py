"""Core data models for skillguard."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 5,
            Severity.MEDIUM: 15,
            Severity.HIGH: 30,
            Severity.CRITICAL: 50,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        raise ValueError(f"Unknown severity: {value!r}")


class TargetKind(str, Enum):
    SKILL = "skill"
    AGENT_RULES = "agent_rules"
    MCP_MANIFEST = "mcp_manifest"
    PLUGIN_MANIFEST = "plugin_manifest"
    PROMPT = "prompt"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class RuleDefinition:
    rule_id: str
    name: str
    category: str
    default_severity: Severity
    description: str
    remediation: str
    owasp_agentic: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    atlas: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "category": self.category,
            "default_severity": self.default_severity.value,
            "description": self.description,
            "remediation": self.remediation,
            "owasp_agentic": list(self.owasp_agentic),
            "cwe": list(self.cwe),
            "atlas": list(self.atlas),
        }


@dataclass
class DiscoveredTarget:
    path: str
    rel_path: str
    kind: TargetKind
    content: str
    raw_bytes: bytes


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    file_path: str
    line: int
    column: int = 1
    end_line: int | None = None
    snippet: str = ""
    evidence: str = ""
    remediation: str = ""
    json_path: str | None = None
    owasp_agentic: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    atlas: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule_id}|{self.file_path}|{self.json_path or ''}|{self.evidence[:160]}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
        }
        if self.end_line is not None:
            data["end_line"] = self.end_line
        if self.json_path:
            data["json_path"] = self.json_path
        if self.owasp_agentic:
            data["owasp_agentic"] = self.owasp_agentic
        if self.cwe:
            data["cwe"] = self.cwe
        if self.atlas:
            data["atlas"] = self.atlas
        if self.metadata:
            data["metadata"] = self.metadata
        return data


@dataclass
class ScanReport:
    root_path: str
    scanned_files: list[dict[str, Any]]
    findings: list[Finding]
    suppressed_count: int = 0
    tool_version: str = "0.1.0"

    @property
    def risk_score(self) -> int:
        if not self.findings:
            return 0
        total = sum(f.severity.weight for f in self.findings)
        return min(100, total)

    @property
    def risk_grade(self) -> str:
        score = self.risk_score
        if score == 0:
            return "A (Clean)"
        if score < 20:
            return "B (Low Risk)"
        if score < 50:
            return "C (Moderate Risk)"
        if score < 80:
            return "D (High Risk)"
        return "F (Critical Risk)"

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def exceeds_threshold(self, fail_on: Severity | None) -> bool:
        if fail_on is None or not self.findings:
            return False
        return any(f.severity.rank >= fail_on.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "skillguard",
            "version": self.tool_version,
            "root_path": self.root_path,
            "summary": {
                "files_scanned": len(self.scanned_files),
                "total_findings": len(self.findings),
                "suppressed_findings": self.suppressed_count,
                "risk_score": self.risk_score,
                "risk_grade": self.risk_grade,
                "severity_counts": self.severity_counts,
            },
            "scanned_files": self.scanned_files,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class DriftEvent:
    event_type: str  # NEW_FILE, REMOVED_FILE, MODIFIED_FILE, TOOL_DRIFT, RUG_PULL_SUSPECTED
    severity: Severity
    rel_path: str
    summary: str
    old_sha256: str | None = None
    new_sha256: str | None = None
    new_findings: list[Finding] = field(default_factory=list)
    diff_preview: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "severity": self.severity.value,
            "rel_path": self.rel_path,
            "summary": self.summary,
            "old_sha256": self.old_sha256,
            "new_sha256": self.new_sha256,
            "new_findings": [f.to_dict() for f in self.new_findings],
            "diff_preview": self.diff_preview,
            "details": self.details,
        }


@dataclass
class VerifyReport:
    lockfile_path: str
    root_path: str
    pinned_count: int
    current_count: int
    events: list[DriftEvent]

    @property
    def has_rug_pull(self) -> bool:
        return any(e.event_type in ("RUG_PULL_SUSPECTED", "TOOL_DRIFT") for e in self.events)

    @property
    def is_clean(self) -> bool:
        return len(self.events) == 0

    def exceeds_threshold(self, fail_on: Severity | None) -> bool:
        if fail_on is None or not self.events:
            return False
        return any(e.severity.rank >= fail_on.rank for e in self.events)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "skillguard",
            "command": "verify",
            "lockfile_path": self.lockfile_path,
            "root_path": self.root_path,
            "summary": {
                "pinned_files": self.pinned_count,
                "current_files": self.current_count,
                "drift_events": len(self.events),
                "rug_pull_suspected": self.has_rug_pull,
                "status": "CLEAN" if self.is_clean else ("RUG_PULL_ALERT" if self.has_rug_pull else "DRIFT_DETECTED"),
            },
            "events": [e.to_dict() for e in self.events],
        }
