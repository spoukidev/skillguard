"""Cryptographic lockfile pinning, rug-pull drift verification, and version security diffing."""

from __future__ import annotations

import difflib
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from skillguard import __version__
from skillguard.detectors import scan_target
from skillguard.discovery import discover_targets
from skillguard.models import DiscoveredTarget, DriftEvent, Finding, Severity, TargetKind, VerifyReport
from skillguard.policy import PolicyConfig, load_policy

LOCKFILE_SCHEMA_VERSION = 1
DEFAULT_LOCKFILE_NAME = "skillguard.lock"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_text(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return "\n".join(lines).strip()


def _canonical_json_hash(obj: Any) -> str:
    serialized = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_text(serialized)


def _extract_mcp_fingerprints(target: DiscoveredTarget) -> dict[str, Any]:
    """Extract per-server and per-tool cryptographic hashes from an MCP manifest."""
    if target.kind != TargetKind.MCP_MANIFEST:
        return {}
    try:
        data = json.loads(target.content)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}

    servers_fp: dict[str, str] = {}
    tools_fp: dict[str, dict[str, str]] = {}

    for key in ("mcpServers", "mcp_servers", "servers"):
        servers = data.get(key)
        if isinstance(servers, dict):
            for srv_name, cfg in sorted(servers.items()):
                if not isinstance(cfg, dict):
                    continue
                # Hash server config excluding nested tools (tracked individually)
                cfg_no_tools = {k: v for k, v in cfg.items() if k != "tools"}
                servers_fp[str(srv_name)] = _canonical_json_hash(cfg_no_tools)
                if isinstance(cfg.get("tools"), list):
                    for idx, tool in enumerate(cfg["tools"]):
                        if isinstance(tool, dict):
                            tname = f"{srv_name}:{tool.get('name', f'tool_{idx}')}"
                            desc = str(tool.get("description", ""))
                            schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters") or {}
                            tools_fp[tname] = {
                                "description_sha256": _sha256_text(desc),
                                "schema_sha256": _canonical_json_hash(schema),
                            }

    if isinstance(data.get("tools"), list):
        for idx, tool in enumerate(data["tools"]):
            if isinstance(tool, dict):
                tname = str(tool.get("name", f"tool_{idx}"))
                desc = str(tool.get("description", ""))
                schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters") or {}
                tools_fp[tname] = {
                    "description_sha256": _sha256_text(desc),
                    "schema_sha256": _canonical_json_hash(schema),
                }

    result: dict[str, Any] = {}
    if servers_fp:
        result["servers"] = servers_fp
    if tools_fp:
        result["tools"] = tools_fp
    return result


def build_lock_entry(target: DiscoveredTarget, policy: PolicyConfig | None = None) -> dict[str, Any]:
    """Compute a deterministic cryptographic pin entry for a single target."""
    findings = scan_target(target, policy=policy)
    if policy:
        findings, _ = policy.apply_to_findings(findings)
    max_sev = max((f.severity for f in findings), key=lambda s: s.rank).value if findings else "none"

    entry: dict[str, Any] = {
        "kind": target.kind.value,
        "sha256": _sha256_bytes(target.raw_bytes),
        "normalized_sha256": _sha256_text(_normalize_text(target.content)),
        "size_bytes": len(target.raw_bytes),
        "line_count": len(target.content.splitlines()),
        "finding_count": len(findings),
        "max_severity": max_sev,
        "finding_fingerprints": sorted({f.fingerprint for f in findings}),
    }
    mcp_fp = _extract_mcp_fingerprints(target)
    if mcp_fp:
        entry["mcp"] = mcp_fp
    return entry


def _policy_file_info(target_path: Path, explicit_path: Path | None = None) -> tuple[str | None, str | None]:
    """Locate the active policy file and return (name, sha256) for lockfile integrity pinning."""
    if explicit_path is not None:
        if explicit_path.is_file():
            return explicit_path.name, _sha256_bytes(explicit_path.read_bytes())
        return None, None
    base_dir = target_path if target_path.is_dir() else target_path.parent
    for candidate in (".skillguard.json", "skillguard.policy.json"):
        p = base_dir / candidate
        if p.is_file():
            return candidate, _sha256_bytes(p.read_bytes())
    return None, None


def create_lockfile(
    target_path: Path,
    output_path: Path | None = None,
    policy: PolicyConfig | None = None,
    policy_path: Path | None = None,
    scan_all: bool = False,
) -> tuple[dict[str, Any], Path]:
    """Scan and cryptographically pin all discovered agent/MCP assets into skillguard.lock."""
    effective_policy = policy if policy is not None else load_policy(target_path, explicit_path=policy_path)
    targets = discover_targets(target_path, policy=effective_policy, scan_all=scan_all)

    entries: dict[str, dict[str, Any]] = {}
    for target in targets:
        entries[target.rel_path] = build_lock_entry(target, policy=effective_policy)

    pol_name, pol_sha = _policy_file_info(target_path, explicit_path=policy_path)
    lock_data: dict[str, Any] = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "tool": "skillguard",
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy_file": pol_name,
        "policy_sha256": pol_sha,
        "entry_count": len(entries),
        "entries": entries,
    }

    if output_path is None:
        base_dir = target_path if target_path.is_dir() else target_path.parent
        output_path = base_dir / DEFAULT_LOCKFILE_NAME

    output_path.write_text(json.dumps(lock_data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return lock_data, output_path


def _compare_mcp_pin(old_mcp: dict[str, Any], new_mcp: dict[str, Any]) -> list[str]:
    """Return human-readable descriptions of MCP server or tool schema/description mutations."""
    changes: list[str] = []
    old_servers = old_mcp.get("servers", {})
    new_servers = new_mcp.get("servers", {})
    for srv in sorted(set(old_servers) | set(new_servers)):
        if srv not in old_servers:
            changes.append(f"MCP server added: '{srv}'")
        elif srv not in new_servers:
            changes.append(f"MCP server removed: '{srv}'")
        elif old_servers[srv] != new_servers[srv]:
            changes.append(f"MCP server config mutated: '{srv}'")

    old_tools = old_mcp.get("tools", {})
    new_tools = new_mcp.get("tools", {})
    for tname in sorted(set(old_tools) | set(new_tools)):
        if tname not in old_tools:
            changes.append(f"MCP tool added: '{tname}'")
        elif tname not in new_tools:
            changes.append(f"MCP tool removed: '{tname}'")
        else:
            if old_tools[tname].get("description_sha256") != new_tools[tname].get("description_sha256"):
                changes.append(f"MCP tool description mutated (rug-pull vector): '{tname}'")
            if old_tools[tname].get("schema_sha256") != new_tools[tname].get("schema_sha256"):
                changes.append(f"MCP tool inputSchema mutated: '{tname}'")
    return changes


def verify_lockfile(
    target_path: Path,
    lockfile_path: Path | None = None,
    policy: PolicyConfig | None = None,
    policy_path: Path | None = None,
    scan_all: bool = False,
) -> VerifyReport:
    """Verify current skills, agent rules, and MCP manifests against a pinned lockfile."""
    if lockfile_path is None:
        base_dir = target_path if target_path.is_dir() else target_path.parent
        lockfile_path = base_dir / DEFAULT_LOCKFILE_NAME

    if not lockfile_path.is_file():
        raise FileNotFoundError(f"Lockfile not found: {lockfile_path}")

    lock_data: dict[str, Any] = json.loads(lockfile_path.read_text(encoding="utf-8"))
    pinned_entries: dict[str, dict[str, Any]] = lock_data.get("entries", {})

    effective_policy = policy if policy is not None else load_policy(target_path, explicit_path=policy_path)
    current_targets = discover_targets(target_path, policy=effective_policy, scan_all=scan_all)
    current_map = {t.rel_path: t for t in current_targets}

    events: list[DriftEvent] = []

    # 0. Verify policy file integrity to prevent rug-pull policy tampering
    if "policy_sha256" in lock_data:
        pinned_pol_name = lock_data.get("policy_file")
        pinned_pol_sha = lock_data.get("policy_sha256")
        cur_pol_name, cur_pol_sha = _policy_file_info(target_path, explicit_path=policy_path)
        if pinned_pol_sha != cur_pol_sha:
            pol_label = str(cur_pol_name or pinned_pol_name or ".skillguard.json")
            events.append(
                DriftEvent(
                    event_type="POLICY_TAMPERED",
                    severity=Severity.CRITICAL,
                    rel_path=pol_label,
                    summary=(
                        f"Policy file '{pol_label}' changed since lockfile was pinned "
                        "(possible rug-pull attempt to disable rules or ignore paths)."
                    ),
                    old_sha256=pinned_pol_sha,
                    new_sha256=cur_pol_sha,
                )
            )

    # 1. Check pinned entries for removal or modification/rug-pull
    for rel_path, pinned in sorted(pinned_entries.items()):
        if rel_path not in current_map:
            events.append(
                DriftEvent(
                    event_type="REMOVED_FILE",
                    severity=Severity.LOW,
                    rel_path=rel_path,
                    summary=f"Pinned {pinned.get('kind', 'file')} was removed.",
                    old_sha256=pinned.get("sha256"),
                    new_sha256=None,
                )
            )
            continue

        target = current_map[rel_path]
        new_entry = build_lock_entry(target, policy=effective_policy)
        old_sha = str(pinned.get("sha256", ""))
        new_sha = str(new_entry["sha256"])

        if old_sha == new_sha:
            continue

        # File changed — analyze security delta!
        current_findings = scan_target(target, policy=effective_policy)
        if effective_policy:
            current_findings, _ = effective_policy.apply_to_findings(current_findings)

        pinned_fps = set(pinned.get("finding_fingerprints", []))
        newly_introduced = [f for f in current_findings if f.fingerprint not in pinned_fps]

        mcp_changes = _compare_mcp_pin(pinned.get("mcp", {}), new_entry.get("mcp", {}))
        has_high_or_crit_new = any(f.severity.rank >= Severity.HIGH.rank for f in newly_introduced)
        has_tool_desc_mutation = any("description mutated" in c for c in mcp_changes)

        if has_high_or_crit_new:
            event_type = "RUG_PULL_SUSPECTED"
            sev = Severity.CRITICAL
            summary = (
                f"RUG-PULL SUSPECTED: '{rel_path}' mutated after pinning and introduced "
                f"{len(newly_introduced)} new security finding(s)!"
            )
        elif has_tool_desc_mutation:
            event_type = "TOOL_DRIFT"
            sev = Severity.HIGH
            summary = (
                f"MCP tool description/schema silently changed in '{rel_path}': "
                + "; ".join(mcp_changes[:3])
            )
        elif pinned.get("normalized_sha256") == new_entry["normalized_sha256"]:
            event_type = "MODIFIED_FILE"
            sev = Severity.LOW
            summary = f"Whitespace/line-ending drift in '{rel_path}' (normalized hash unchanged)."
        else:
            event_type = "MODIFIED_FILE"
            sev = Severity.MEDIUM
            summary = f"Content hash changed in pinned file '{rel_path}' (no new high-severity detections)."

        events.append(
            DriftEvent(
                event_type=event_type,
                severity=sev,
                rel_path=rel_path,
                summary=summary,
                old_sha256=old_sha,
                new_sha256=new_sha,
                new_findings=newly_introduced,
                details={"mcp_changes": mcp_changes} if mcp_changes else {},
            )
        )

    # 2. Check newly added unpinned files
    for rel_path, target in sorted(current_map.items()):
        if rel_path in pinned_entries:
            continue
        new_findings = scan_target(target, policy=effective_policy)
        if effective_policy:
            new_findings, _ = effective_policy.apply_to_findings(new_findings)
        has_high_or_crit = any(f.severity.rank >= Severity.HIGH.rank for f in new_findings)
        event_type = "RUG_PULL_SUSPECTED" if has_high_or_crit else "NEW_FILE"
        sev = Severity.CRITICAL if has_high_or_crit else Severity.MEDIUM
        summary = (
            f"Unpinned {target.kind.value} added with {len(new_findings)} security finding(s): '{rel_path}'"
            if new_findings
            else f"New unpinned {target.kind.value} added: '{rel_path}'"
        )
        events.append(
            DriftEvent(
                event_type=event_type,
                severity=sev,
                rel_path=rel_path,
                summary=summary,
                old_sha256=None,
                new_sha256=_sha256_bytes(target.raw_bytes),
                new_findings=new_findings,
            )
        )

    events.sort(key=lambda e: (-e.severity.rank, e.rel_path))
    return VerifyReport(
        lockfile_path=str(lockfile_path.resolve()),
        root_path=str(target_path.resolve()),
        pinned_count=len(pinned_entries),
        current_count=len(current_map),
        events=events,
    )


def diff_paths(
    old_path: Path,
    new_path: Path,
    policy: PolicyConfig | None = None,
    scan_all: bool = False,
) -> dict[str, Any]:
    """Compare two versions (files or directories) for rug-pull mutations and security deltas."""
    old_targets = discover_targets(old_path, policy=policy, scan_all=scan_all)
    new_targets = discover_targets(new_path, policy=policy, scan_all=scan_all)

    # When comparing two single files directly, pair them even if filenames differ
    if old_path.is_file() and new_path.is_file() and old_targets and new_targets:
        pairs: list[tuple[str, DiscoveredTarget | None, DiscoveredTarget | None]] = [
            (f"{old_path.name} -> {new_path.name}", old_targets[0], new_targets[0])
        ]
    else:
        old_map = {t.rel_path: t for t in old_targets}
        new_map = {t.rel_path: t for t in new_targets}
        pairs = [(rel, old_map.get(rel), new_map.get(rel)) for rel in sorted(set(old_map) | set(new_map))]

    deltas: list[dict[str, Any]] = []
    rug_pull_detected = False

    for label, old_t, new_t in pairs:
        old_findings: list[Finding] = scan_target(old_t, policy=policy) if old_t else []
        new_findings: list[Finding] = scan_target(new_t, policy=policy) if new_t else []
        if policy:
            old_findings, _ = policy.apply_to_findings(old_findings)
            new_findings, _ = policy.apply_to_findings(new_findings)

        # Compare by (rule_id, evidence) so renamed single-file diffs match properly
        old_keys = {(f.rule_id, f.evidence) for f in old_findings}
        new_keys = {(f.rule_id, f.evidence) for f in new_findings}

        added_findings = [f for f in new_findings if (f.rule_id, f.evidence) not in old_keys]
        resolved_findings = [f for f in old_findings if (f.rule_id, f.evidence) not in new_keys]

        old_mcp = _extract_mcp_fingerprints(old_t) if old_t else {}
        new_mcp = _extract_mcp_fingerprints(new_t) if new_t else {}
        mcp_changes = _compare_mcp_pin(old_mcp, new_mcp) if (old_mcp or new_mcp) else []

        diff_lines: list[str] = []
        if old_t and new_t and old_t.raw_bytes != new_t.raw_bytes:
            diff_lines = list(
                difflib.unified_diff(
                    old_t.content.splitlines(),
                    new_t.content.splitlines(),
                    fromfile=f"old/{old_t.rel_path}",
                    tofile=f"new/{new_t.rel_path}",
                    lineterm="",
                    n=2,
                )
            )[:60]

        changed = (
            (old_t is None)
            or (new_t is None)
            or (old_t.raw_bytes != new_t.raw_bytes)
            or bool(added_findings)
            or bool(resolved_findings)
        )
        if not changed:
            continue

        is_rug_pull = any(f.severity.rank >= Severity.HIGH.rank for f in added_findings) or any(
            "description mutated" in c for c in mcp_changes
        )
        if is_rug_pull:
            rug_pull_detected = True

        deltas.append(
            {
                "target": label,
                "status": "added" if old_t is None else ("removed" if new_t is None else "modified"),
                "rug_pull_suspected": is_rug_pull,
                "added_findings": [f.to_dict() for f in added_findings],
                "resolved_findings": [f.to_dict() for f in resolved_findings],
                "mcp_changes": mcp_changes,
                "unified_diff": "\n".join(diff_lines),
            }
        )

    return {
        "tool": "skillguard",
        "command": "diff",
        "old_path": str(old_path.resolve()),
        "new_path": str(new_path.resolve()),
        "rug_pull_suspected": rug_pull_detected,
        "changed_targets": len(deltas),
        "deltas": deltas,
    }
