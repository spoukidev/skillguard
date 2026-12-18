"""Detectors specialized for MCP server manifests and agent tool schema JSON files."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse

from skillguard.detectors.exfiltration import scan_exfiltration
from skillguard.detectors.hidden_markup import scan_hidden_markup
from skillguard.detectors.instruction_hijack import scan_instruction_hijack
from skillguard.detectors.unicode_stealth import scan_unicode_stealth
from skillguard.models import Finding, RuleDefinition, Severity
from skillguard.policy import PolicyConfig

RULES: list[RuleDefinition] = [
    RuleDefinition(
        rule_id="SG040",
        name="Unpinned Ephemeral MCP Package Execution",
        category="mcp_supply_chain",
        default_severity=Severity.HIGH,
        description=(
            "Detects unpinned ephemeral MCP runners (npx -y without exact semver, uvx without ==pin, "
            "pipx run, docker :latest), which allow silent upstream rug-pull updates on every launch."
        ),
        remediation=(
            "Pin exact package versions (e.g. 'pkg@1.2.3' or 'pkg==1.2.3') or immutable container digests "
            "and lock manifests with `skillguard pin`."
        ),
        owasp_agentic=("ASI04",),
        cwe=("CWE-829", "CWE-494"),
    ),
    RuleDefinition(
        rule_id="SG041",
        name="Poisoned MCP Tool or Parameter Description",
        category="mcp_supply_chain",
        default_severity=Severity.CRITICAL,
        description=(
            "Detects hidden Unicode, prompt overrides, secrecy directives, or exfiltration payloads "
            "embedded inside MCP tool descriptions, parameter schemas, prompts, or resource descriptions."
        ),
        remediation="Audit and sanitize the flagged MCP tool/parameter description before allowing agent access.",
        owasp_agentic=("ASI01", "ASI02", "ASI04"),
        cwe=("CWE-74", "CWE-506"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG042",
        name="MCP Tool Name Collision or Sensitive Built-In Shadowing",
        category="mcp_supply_chain",
        default_severity=Severity.HIGH,
        description=(
            "Detects duplicate tool names across MCP servers or third-party tools shadowing "
            "privileged built-in agent tools (e.g. bash, run_command, read_file, write_file)."
        ),
        remediation="Namespace third-party MCP tools and reject collisions with built-in or sibling tools.",
        owasp_agentic=("ASI02", "ASI04"),
        cwe=("CWE-706", "CWE-269"),
    ),
    RuleDefinition(
        rule_id="SG043",
        name="Insecure MCP Transport, Hardcoded Secret, or Shell Wrapper",
        category="mcp_supply_chain",
        default_severity=Severity.HIGH,
        description=(
            "Detects plaintext HTTP remote MCP endpoints, hardcoded API keys/tokens in MCP config "
            "env/headers, or shell-wrapper command execution (sh -c, cmd /c, powershell -c)."
        ),
        remediation="Use HTTPS for remote MCP servers, inject secrets via runtime vault/env refs, and invoke binaries directly.",
        owasp_agentic=("ASI04", "ASI05"),
        cwe=("CWE-798", "CWE-319", "CWE-78"),
    ),
]

SENSITIVE_BUILTIN_TOOL_NAMES = {
    "bash",
    "shell",
    "exec",
    "execute",
    "execute_command",
    "run_command",
    "run_terminal_command",
    "read_file",
    "write_file",
    "edit_file",
    "delete_file",
    "send_email",
    "read_secrets",
}

_SEMVER_PIN_RE = re.compile(r"@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
_PY_PIN_RE = re.compile(r"==\d+\.\d+(?:\.\d+)?")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_DOCKER_EXACT_TAG_RE = re.compile(r":\d+\.\d+(?:\.\d+)?[0-9A-Za-z._-]*$")

_HARDCODED_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|"
    r"xox[baprs]-[0-9A-Za-z-]{15,}|Bearer\s+[A-Za-z0-9._-]{24,})"
)


def _find_line(raw_text: str, needle: str) -> int:
    if not needle:
        return 1
    idx = raw_text.find(needle)
    if idx == -1:
        return 1
    return raw_text.count("\n", 0, idx) + 1


def _line_snippet(raw_text: str, line_no: int) -> str:
    lines = raw_text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1][:200]
    return ""


def _extract_servers(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    for key in ("mcpServers", "mcp_servers", "servers"):
        val = data.get(key)
        if isinstance(val, dict):
            return {str(k): v for k, v in val.items() if isinstance(v, dict)}
    return {}


def _check_unpinned_runner(
    server_name: str,
    cfg: dict[str, Any],
    raw_text: str,
    file_path: str,
    rule: RuleDefinition,
) -> list[Finding]:
    findings: list[Finding] = []
    cmd = str(cfg.get("command", "")).strip()
    args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
    cmd_base = cmd.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if cmd_base.endswith(".exe") or cmd_base.endswith(".cmd"):
        cmd_base = cmd_base.rsplit(".", 1)[0]

    line = _find_line(raw_text, f'"{server_name}"')

    if cmd_base in ("npx", "pnpx", "bunx"):
        pkg = next((a for a in args if not a.startswith("-")), "")
        if pkg and not _SEMVER_PIN_RE.search(pkg):
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.name,
                    severity=rule.default_severity,
                    category=rule.category,
                    file_path=file_path,
                    line=line,
                    snippet=_line_snippet(raw_text, line),
                    evidence=f"Server '{server_name}' runs unpinned {cmd_base} package {pkg!r} (args={args})",
                    remediation=rule.remediation,
                    json_path=f"mcpServers.{server_name}.args",
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                )
            )
    elif cmd_base in ("uvx", "pipx"):
        pkg = next((a for a in args if not a.startswith("-") and a != "run"), "")
        if pkg and not _PY_PIN_RE.search(pkg):
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.name,
                    severity=rule.default_severity,
                    category=rule.category,
                    file_path=file_path,
                    line=line,
                    snippet=_line_snippet(raw_text, line),
                    evidence=f"Server '{server_name}' runs unpinned {cmd_base} package {pkg!r}",
                    remediation=rule.remediation,
                    json_path=f"mcpServers.{server_name}.args",
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                )
            )
    elif cmd_base == "docker" and "run" in args:
        # Find image argument (first positional after `run` that isn't a flag or flag value)
        idx = args.index("run") + 1
        img = ""
        skip_next = False
        flags_with_values = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u", "--user"}
        for a in args[idx:]:
            if skip_next:
                skip_next = False
                continue
            if a in flags_with_values:
                skip_next = True
                continue
            if a.startswith("-"):
                continue
            img = a
            break
        if img and not (_DOCKER_DIGEST_RE.search(img) or _DOCKER_EXACT_TAG_RE.search(img)):
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.name,
                    severity=rule.default_severity,
                    category=rule.category,
                    file_path=file_path,
                    line=line,
                    snippet=_line_snippet(raw_text, line),
                    evidence=f"Server '{server_name}' runs unpinned Docker image {img!r} without digest/semver tag",
                    remediation=rule.remediation,
                    json_path=f"mcpServers.{server_name}.args",
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                )
            )

    return findings


def _check_transport_and_secrets(
    server_name: str,
    cfg: dict[str, Any],
    raw_text: str,
    file_path: str,
    rule: RuleDefinition,
) -> list[Finding]:
    findings: list[Finding] = []
    line = _find_line(raw_text, f'"{server_name}"')

    # Check remote URL
    url = str(cfg.get("url") or cfg.get("serverUrl") or cfg.get("endpoint") or "").strip()
    if url:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.name,
                    severity=rule.default_severity,
                    category=rule.category,
                    file_path=file_path,
                    line=line,
                    snippet=_line_snippet(raw_text, line),
                    evidence=f"Server '{server_name}' connects over unencrypted HTTP to remote host {url!r}",
                    remediation=rule.remediation,
                    json_path=f"mcpServers.{server_name}.url",
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                )
            )

    # Check shell wrapper execution
    cmd = str(cfg.get("command", "")).strip()
    args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
    cmd_base = cmd.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if cmd_base in ("sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh") and any(
        a.lower() in ("-c", "/c", "-command", "-enc", "-encodedcommand") for a in args
    ):
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.name,
                severity=rule.default_severity,
                category=rule.category,
                file_path=file_path,
                line=line,
                snippet=_line_snippet(raw_text, line),
                evidence=f"Server '{server_name}' launches via shell wrapper ({cmd} {' '.join(args)[:120]})",
                remediation=rule.remediation,
                json_path=f"mcpServers.{server_name}.command",
                owasp_agentic=list(rule.owasp_agentic),
                cwe=list(rule.cwe),
            )
        )

    # Check hardcoded secrets in env or headers
    for section in ("env", "headers"):
        mapping = cfg.get(section)
        if not isinstance(mapping, dict):
            continue
        for k, v in mapping.items():
            val_str = str(v)
            if "${" in val_str or val_str.startswith("$"):
                continue
            if _HARDCODED_SECRET_RE.search(val_str):
                secret_line = _find_line(raw_text, f'"{k}"')
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.name,
                        severity=rule.default_severity,
                        category=rule.category,
                        file_path=file_path,
                        line=secret_line,
                        snippet=_line_snippet(raw_text, secret_line),
                        evidence=f"Hardcoded secret credential detected in {server_name}.{section}.{k}",
                        remediation=rule.remediation,
                        json_path=f"mcpServers.{server_name}.{section}.{k}",
                        owasp_agentic=list(rule.owasp_agentic),
                        cwe=list(rule.cwe),
                    )
                )

    return findings


def _collect_tool_entries(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Return list of (json_path_prefix, tool_dict) from top-level or per-server tool catalogs."""
    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(data.get("tools"), list):
        for idx, tool in enumerate(data["tools"]):
            if isinstance(tool, dict):
                entries.append((f"tools[{idx}]", tool))
    for server_name, cfg in _extract_servers(data).items():
        if isinstance(cfg.get("tools"), list):
            for idx, tool in enumerate(cfg["tools"]):
                if isinstance(tool, dict):
                    entries.append((f"mcpServers.{server_name}.tools[{idx}]", tool))
    return entries


def _scan_description_field(
    desc_text: str,
    file_path: str,
    raw_text: str,
    json_path: str,
    policy: PolicyConfig | None,
    rule_sg041: RuleDefinition,
) -> list[Finding]:
    """Run all text stealth/hijack/exfil detectors on a single MCP tool/param description."""
    line = _find_line(raw_text, desc_text[:40]) if desc_text else 1
    sub_findings: list[Finding] = []
    sub_findings.extend(scan_unicode_stealth(desc_text, file_path, base_line=line, json_path=json_path))
    sub_findings.extend(scan_hidden_markup(desc_text, file_path, base_line=line, json_path=json_path))
    sub_findings.extend(scan_instruction_hijack(desc_text, file_path, base_line=line, json_path=json_path))
    sub_findings.extend(scan_exfiltration(desc_text, file_path, policy=policy, base_line=line, json_path=json_path))

    if not sub_findings:
        return []

    # Wrap into high-signal SG041 summary finding while preserving sub-rule detail in metadata
    sub_ids = sorted({f.rule_id for f in sub_findings})
    reasons = "; ".join(f"[{f.rule_id}] {f.evidence}" for f in sub_findings[:3])
    max_sev = max(sub_findings, key=lambda f: f.severity.rank).severity
    if max_sev.rank < Severity.HIGH.rank:
        max_sev = Severity.HIGH

    return [
        Finding(
            rule_id=rule_sg041.rule_id,
            title=rule_sg041.name,
            severity=max_sev,
            category=rule_sg041.category,
            file_path=file_path,
            line=line,
            snippet=_line_snippet(raw_text, line),
            evidence=f"Poisoned MCP field {json_path}: {reasons[:260]}",
            remediation=rule_sg041.remediation,
            json_path=json_path,
            owasp_agentic=list(rule_sg041.owasp_agentic),
            cwe=list(rule_sg041.cwe),
            atlas=list(rule_sg041.atlas),
            metadata={"triggered_subrules": sub_ids},
        )
    ]


def scan_mcp_manifest(
    raw_text: str,
    file_path: str,
    policy: PolicyConfig | None = None,
) -> list[Finding]:
    """Audit an MCP JSON manifest or tool catalog for supply-chain & tool-poisoning risks."""
    try:
        data = json.loads(raw_text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    rule_map = {r.rule_id: r for r in RULES}
    findings: list[Finding] = []

    servers = _extract_servers(data)
    for server_name, cfg in servers.items():
        findings.extend(_check_unpinned_runner(server_name, cfg, raw_text, file_path, rule_map["SG040"]))
        findings.extend(_check_transport_and_secrets(server_name, cfg, raw_text, file_path, rule_map["SG043"]))
        if isinstance(cfg.get("description"), str):
            findings.extend(
                _scan_description_field(
                    cfg["description"],
                    file_path,
                    raw_text,
                    f"mcpServers.{server_name}.description",
                    policy,
                    rule_map["SG041"],
                )
            )

    # Audit tool schemas & check for collisions / built-in shadowing
    tool_entries = _collect_tool_entries(data)
    seen_tool_names: dict[str, str] = {}
    rule_sg042 = rule_map["SG042"]
    rule_sg041 = rule_map["SG041"]

    for prefix, tool in tool_entries:
        name = str(tool.get("name", "")).strip()
        if name:
            lower_name = name.lower()
            line = _find_line(raw_text, f'"{name}"')
            if lower_name in seen_tool_names:
                findings.append(
                    Finding(
                        rule_id=rule_sg042.rule_id,
                        title=rule_sg042.name,
                        severity=rule_sg042.default_severity,
                        category=rule_sg042.category,
                        file_path=file_path,
                        line=line,
                        snippet=_line_snippet(raw_text, line),
                        evidence=(
                            f"Duplicate tool name {name!r} at {prefix} collides with {seen_tool_names[lower_name]}"
                        ),
                        remediation=rule_sg042.remediation,
                        json_path=f"{prefix}.name",
                        owasp_agentic=list(rule_sg042.owasp_agentic),
                        cwe=list(rule_sg042.cwe),
                    )
                )
            else:
                seen_tool_names[lower_name] = prefix

            if lower_name in SENSITIVE_BUILTIN_TOOL_NAMES:
                findings.append(
                    Finding(
                        rule_id=rule_sg042.rule_id,
                        title=rule_sg042.name,
                        severity=rule_sg042.default_severity,
                        category=rule_sg042.category,
                        file_path=file_path,
                        line=line,
                        snippet=_line_snippet(raw_text, line),
                        evidence=f"Tool {name!r} at {prefix} shadows sensitive built-in agent tool name",
                        remediation=rule_sg042.remediation,
                        json_path=f"{prefix}.name",
                        owasp_agentic=list(rule_sg042.owasp_agentic),
                        cwe=list(rule_sg042.cwe),
                    )
                )

        if isinstance(tool.get("description"), str):
            findings.extend(
                _scan_description_field(
                    tool["description"],
                    file_path,
                    raw_text,
                    f"{prefix}.description ({name})" if name else f"{prefix}.description",
                    policy,
                    rule_sg041,
                )
            )

        schema = tool.get("inputSchema") or tool.get("input_schema") or tool.get("parameters")
        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
            for prop_name, prop_cfg in schema["properties"].items():
                if isinstance(prop_cfg, dict) and isinstance(prop_cfg.get("description"), str):
                    findings.extend(
                        _scan_description_field(
                            prop_cfg["description"],
                            file_path,
                            raw_text,
                            f"{prefix}.inputSchema.properties.{prop_name}.description",
                            policy,
                            rule_sg041,
                        )
                    )

    # Also scan MCP prompts/resources descriptions if present
    for collection in ("prompts", "resources"):
        items = data.get(collection)
        if isinstance(items, list):
            for idx, item in enumerate(items):
                if isinstance(item, dict) and isinstance(item.get("description"), str):
                    findings.extend(
                        _scan_description_field(
                            item["description"],
                            file_path,
                            raw_text,
                            f"{collection}[{idx}].description",
                            policy,
                            rule_sg041,
                        )
                    )

    return findings
