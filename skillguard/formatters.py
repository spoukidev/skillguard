"""Output formatters: Terminal (ANSI/plain), JSON, SARIF 2.1.0, and Markdown."""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any
from urllib.parse import quote

from skillguard import __version__
from skillguard.detectors import RULE_BY_ID
from skillguard.models import Finding, ScanReport, Severity, VerifyReport

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
REPO_URL = "https://github.com/spoukidev/skillguard"

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "bright_red": "\033[91m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "green": "\033[32m",
    "magenta": "\033[35m",
}


def _should_color(no_color: bool = False) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _c(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{_ANSI.get(color, '')}{text}{_ANSI['reset']}"


def _sev_color(sev: Severity) -> str:
    return {
        Severity.CRITICAL: "bright_red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }[sev]


def _security_severity_score(sev: Severity) -> str:
    """CVSS-like numeric score string expected by GitHub Code Scanning SARIF."""
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.8",
        Severity.MEDIUM: "5.3",
        Severity.LOW: "2.5",
        Severity.INFO: "0.0",
    }[sev]


def format_scan_terminal(report: ScanReport, no_color: bool = False) -> str:
    color = _should_color(no_color)
    lines: list[str] = []

    header = _c(f"skillguard v{report.tool_version}", "bold", color)
    lines.append(f"{header}  |  Target: {report.root_path}")
    lines.append("-" * 76)

    counts = report.severity_counts
    grade_color = "green" if report.risk_score == 0 else ("yellow" if report.risk_score < 50 else "bright_red")
    lines.append(
        f"Files scanned: {len(report.scanned_files)}  |  "
        f"Findings: {len(report.findings)}  |  "
        f"Risk Score: {_c(f'{report.risk_score}/100 {report.risk_grade}', grade_color, color)}"
    )
    lines.append(
        "Breakdown: "
        + "  ".join(
            [
                _c(f"CRIT={counts['critical']}", "bright_red", color),
                _c(f"HIGH={counts['high']}", "red", color),
                _c(f"MED={counts['medium']}", "yellow", color),
                _c(f"LOW={counts['low']}", "cyan", color),
                _c(f"INFO={counts['info']}", "dim", color),
            ]
        )
    )
    if report.suppressed_count:
        lines.append(f"Suppressed by policy: {report.suppressed_count}")
    lines.append("-" * 76)

    if not report.findings:
        lines.append(_c("[PASS] No agent skill, rules, or MCP security issues detected.", "green", color))
        return "\n".join(lines)

    for idx, f in enumerate(report.findings, start=1):
        sev_badge = _c(f"[{f.severity.value.upper():8s}]", _sev_color(f.severity), color)
        loc = f"{f.file_path}:{f.line}:{f.column}"
        if f.json_path:
            loc = f"{loc} ({f.json_path})"
        lines.append(f"{idx:2d}. {sev_badge} {_c(f.rule_id, 'bold', color)}  {f.title}")
        lines.append(f"    Location : {loc}")
        lines.append(f"    Evidence : {f.evidence}")
        tags = [*f.owasp_agentic, *f.cwe, *f.atlas]
        if tags:
            lines.append(f"    Mapping  : {', '.join(tags)}")
        if f.remediation:
            lines.append(f"    Fix      : {f.remediation}")
        lines.append("")

    return "\n".join(lines).rstrip()


def format_scan_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_scan_sarif(report: ScanReport) -> str:
    """Produce a GitHub Code Scanning compliant SARIF 2.1.0 document."""
    rules_index: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_index:
            rule_def = RULE_BY_ID.get(f.rule_id)
            tags = ["security", "ai-agent-security", f.category, *f.owasp_agentic, *f.cwe, *f.atlas]
            base_sev = rule_def.default_severity if rule_def else f.severity
            raw_name = rule_def.name if rule_def else f.rule_id
            pascal_name = "".join(p[:1].upper() + p[1:] for p in re.findall(r"[A-Za-z0-9]+", raw_name)) or f.rule_id
            rules_index[f.rule_id] = {
                "id": f.rule_id,
                "name": pascal_name,
                "shortDescription": {"text": rule_def.name if rule_def else f.title},
                "fullDescription": {"text": rule_def.description if rule_def else f.title},
                "help": {
                    "text": rule_def.remediation if rule_def else f.remediation,
                    "markdown": f"**Remediation:** {rule_def.remediation if rule_def else f.remediation}",
                },
                "defaultConfiguration": {"level": base_sev.sarif_level},
                "properties": {
                    "tags": tags,
                    "precision": "high",
                    "security-severity": _security_severity_score(base_sev),
                },
            }

        region: dict[str, Any] = {
            "startLine": max(1, f.line),
            "startColumn": max(1, f.column),
        }
        if f.end_line and f.end_line >= f.line:
            region["endLine"] = f.end_line
        if f.snippet:
            region["snippet"] = {"text": f.snippet}

        msg = f"{f.title}: {f.evidence}"
        if f.json_path:
            msg = f"[{f.json_path}] {msg}"

        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(f.file_path.replace("\\", "/"), safe="/")},
                            "region": region,
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.fingerprint,
                },
                "properties": {
                    "severity": f.severity.value,
                    "category": f.category,
                    "owasp_agentic": f.owasp_agentic,
                    "cwe": f.cwe,
                    "atlas": f.atlas,
                },
            }
        )

    sarif: dict[str, Any] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skillguard",
                        "version": __version__,
                        "informationUri": REPO_URL,
                        "rules": list(rules_index.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def format_scan_markdown(report: ScanReport) -> str:
    counts = report.severity_counts
    status_badge = "PASS" if not report.findings else "FINDINGS DETECTED"
    lines = [
        f"## skillguard Security Audit — {status_badge}",
        "",
        f"- **Files scanned:** `{len(report.scanned_files)}`",
        f"- **Risk Score:** `{report.risk_score}/100` ({report.risk_grade})",
        f"- **Findings:** `{len(report.findings)}` "
        f"(Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']})",
        "",
    ]

    if not report.findings:
        lines.append("No malicious instructions, hidden Unicode smuggling, or MCP supply-chain risks found.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | File | Line | Evidence |")
    lines.append("| --- | --- | --- | ---: | --- |")
    for f in report.findings:
        ev = f.evidence.replace("|", "\\|").replace("\n", " ")[:140]
        loc_file = f"`{f.file_path}`" + (f" (`{f.json_path}`)" if f.json_path else "")
        lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | {loc_file} | {f.line} | {ev} |")

    return "\n".join(lines)


def format_verify_terminal(report: VerifyReport, no_color: bool = False) -> str:
    color = _should_color(no_color)
    lines = [
        f"{_c('skillguard verify', 'bold', color)}  |  Lockfile: {report.lockfile_path}",
        "-" * 76,
        f"Pinned files: {report.pinned_count}  |  Current files: {report.current_count}  |  Drift events: {len(report.events)}",
        "-" * 76,
    ]
    if report.is_clean:
        lines.append(_c("[VERIFIED] All agent skills, rules, and MCP manifests match pinned hashes.", "green", color))
        return "\n".join(lines)

    for idx, ev in enumerate(report.events, start=1):
        badge = _c(f"[{ev.severity.value.upper():8s}]", _sev_color(ev.severity), color)
        lines.append(f"{idx:2d}. {badge} {_c(ev.event_type, 'bold', color)}  {ev.rel_path}")
        lines.append(f"    Summary : {ev.summary}")
        if ev.old_sha256 and ev.new_sha256:
            lines.append(f"    SHA-256 : {ev.old_sha256[:12]} -> {ev.new_sha256[:12]}")
        if ev.details.get("mcp_changes"):
            for change in ev.details["mcp_changes"]:
                lines.append(f"    MCP     : {change}")
        for nf in ev.new_findings:
            lines.append(f"    NEW     : [{nf.severity.value.upper()}] {nf.rule_id} line {nf.line} — {nf.evidence}")
        lines.append("")

    return "\n".join(lines).rstrip()


def format_verify_markdown(report: VerifyReport) -> str:
    status = "VERIFIED" if report.is_clean else ("RUG-PULL ALERT" if report.has_rug_pull else "DRIFT DETECTED")
    lines = [
        f"## skillguard Lockfile Verification — {status}",
        "",
        f"- **Pinned files:** `{report.pinned_count}`",
        f"- **Current files:** `{report.current_count}`",
        f"- **Drift events:** `{len(report.events)}`",
        "",
    ]
    if report.is_clean:
        lines.append("All pinned skills, agent rules, and MCP manifests match their cryptographic hashes.")
        return "\n".join(lines)

    lines.append("| Severity | Event | Path | Summary |")
    lines.append("| --- | --- | --- | --- |")
    for ev in report.events:
        summary = ev.summary.replace("|", "\\|")
        lines.append(f"| **{ev.severity.value.upper()}** | `{ev.event_type}` | `{ev.rel_path}` | {summary} |")
    return "\n".join(lines)


def format_diff_terminal(diff_data: dict[str, Any], no_color: bool = False) -> str:
    color = _should_color(no_color)
    lines = [
        f"{_c('skillguard diff', 'bold', color)}  |  {diff_data['old_path']}  ->  {diff_data['new_path']}",
        "-" * 76,
    ]
    if not diff_data["deltas"]:
        lines.append(_c("[CLEAN] No changes or security regressions detected between versions.", "green", color))
        return "\n".join(lines)

    status = (
        _c("RUG-PULL SUSPECTED", "bright_red", color)
        if diff_data["rug_pull_suspected"]
        else _c("CHANGES DETECTED", "yellow", color)
    )
    lines.append(f"Status: {status}  |  Changed targets: {diff_data['changed_targets']}")
    lines.append("-" * 76)

    for delta in diff_data["deltas"]:
        flag = _c(" [RUG-PULL]", "bright_red", color) if delta["rug_pull_suspected"] else ""
        lines.append(f"* {delta['target']} ({delta['status']}){flag}")
        for mc in delta.get("mcp_changes", []):
            lines.append(f"    MCP change : {mc}")
        for af in delta.get("added_findings", []):
            lines.append(
                f"    + NEW [{af['severity'].upper()}] {af['rule_id']} (line {af['line']}): {af['evidence']}"
            )
        for rf in delta.get("resolved_findings", []):
            lines.append(f"    - RESOLVED [{rf['severity'].upper()}] {rf['rule_id']}")
        if delta.get("unified_diff"):
            lines.append("    Diff preview:")
            for dl in delta["unified_diff"].splitlines()[:18]:
                lines.append(f"      {dl}")
        lines.append("")

    return "\n".join(lines).rstrip()
