"""Detector registry and unified scan orchestrator."""

from __future__ import annotations

import re
from pathlib import Path

from skillguard import __version__
from skillguard.detectors import (
    exfiltration,
    hidden_markup,
    instruction_hijack,
    mcp_manifest,
    unicode_stealth,
)
from skillguard.discovery import discover_targets
from skillguard.models import DiscoveredTarget, Finding, RuleDefinition, ScanReport, TargetKind
from skillguard.policy import PolicyConfig, load_policy

ALL_RULES: list[RuleDefinition] = [
    *unicode_stealth.RULES,
    *hidden_markup.RULES,
    *instruction_hijack.RULES,
    *exfiltration.RULES,
    *mcp_manifest.RULES,
]

RULE_BY_ID: dict[str, RuleDefinition] = {r.rule_id: r for r in ALL_RULES}


def _scan_custom_rules(target: DiscoveredTarget, policy: PolicyConfig) -> list[Finding]:
    findings: list[Finding] = []
    for custom in policy.custom_rules:
        try:
            regex = re.compile(custom.pattern, re.IGNORECASE)
        except re.error:
            continue
        seen_lines: set[int] = set()
        for match in regex.finditer(target.content):
            line = target.content.count("\n", 0, match.start()) + 1
            if line in seen_lines:
                continue
            seen_lines.add(line)
            last_nl = target.content.rfind("\n", 0, match.start())
            col = match.start() + 1 if last_nl == -1 else match.start() - last_nl
            lines = target.content.splitlines()
            snippet = lines[line - 1][:200] if 1 <= line <= len(lines) else ""
            findings.append(
                Finding(
                    rule_id=custom.rule_id,
                    title=custom.title,
                    severity=custom.severity,
                    category=custom.category,
                    file_path=target.rel_path,
                    line=line,
                    column=col,
                    snippet=snippet,
                    evidence=f"Custom rule pattern matched: {match.group(0)[:140]!r}",
                    remediation=custom.remediation,
                )
            )
    return findings


def scan_target(target: DiscoveredTarget, policy: PolicyConfig | None = None) -> list[Finding]:
    """Run all applicable detectors against a single DiscoveredTarget."""
    findings: list[Finding] = []

    if target.kind == TargetKind.MCP_MANIFEST:
        # Specialized JSON/schema auditing gives precise JSON paths & MCP supply-chain checks
        mcp_findings = mcp_manifest.scan_mcp_manifest(target.content, target.rel_path, policy=policy)
        findings.extend(mcp_findings)
        # If JSON parsing failed (e.g. JSONC comments/trailing commas or invalid JSON), fall back to text detectors
        json_ok = True
        try:
            import json as _json

            parsed = _json.loads(target.content)
            json_ok = isinstance(parsed, dict)
        except Exception:
            json_ok = False
        if not json_ok:
            findings.extend(hidden_markup.scan_hidden_markup(target.content, target.rel_path))
            findings.extend(instruction_hijack.scan_instruction_hijack(target.content, target.rel_path))
            findings.extend(exfiltration.scan_exfiltration(target.content, target.rel_path, policy=policy))
        # Also catch raw-file Unicode smuggling outside description fields
        raw_unicode = unicode_stealth.scan_unicode_stealth(target.content, target.rel_path)
        existing_lines = {(f.line, f.rule_id) for f in findings}
        for u in raw_unicode:
            if (u.line, "SG041") not in existing_lines and (u.line, u.rule_id) not in existing_lines:
                findings.append(u)
    else:
        findings.extend(unicode_stealth.scan_unicode_stealth(target.content, target.rel_path))
        findings.extend(hidden_markup.scan_hidden_markup(target.content, target.rel_path))
        findings.extend(instruction_hijack.scan_instruction_hijack(target.content, target.rel_path))
        findings.extend(exfiltration.scan_exfiltration(target.content, target.rel_path, policy=policy))

    if policy and policy.custom_rules:
        findings.extend(_scan_custom_rules(target, policy))

    # Deduplicate identical fingerprints on the same file+line+rule
    deduped: list[Finding] = []
    seen: set[tuple[str, str, int, str | None]] = set()
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.json_path)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)

    deduped.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return deduped


def scan_path(
    target_path: Path,
    policy: PolicyConfig | None = None,
    policy_path: Path | None = None,
    scan_all: bool = False,
) -> ScanReport:
    """Discover and scan all agent skills, rules, and MCP manifests under target_path."""
    effective_policy = policy if policy is not None else load_policy(target_path, explicit_path=policy_path)
    targets = discover_targets(target_path, policy=effective_policy, scan_all=scan_all)

    all_findings: list[Finding] = []
    scanned_meta: list[dict[str, object]] = []
    for target in targets:
        target_findings = scan_target(target, policy=effective_policy)
        all_findings.extend(target_findings)
        scanned_meta.append(
            {
                "path": target.rel_path,
                "kind": target.kind.value,
                "bytes": len(target.raw_bytes),
                "findings": len(target_findings),
            }
        )

    filtered, suppressed = effective_policy.apply_to_findings(all_findings)
    filtered.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))

    return ScanReport(
        root_path=str(target_path.resolve()),
        scanned_files=scanned_meta,
        findings=filtered,
        suppressed_count=suppressed,
        tool_version=__version__,
    )
