"""Auto-discovery of AI agent skills, instruction files, rules, and MCP manifests."""

from __future__ import annotations

import json
import os
from pathlib import Path

from skillguard.models import DiscoveredTarget, TargetKind
from skillguard.policy import PolicyConfig

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    ".tox",
    "site-packages",
    "target",
}

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB guard against huge binary/data blobs

EXACT_AGENT_RULE_NAMES = {
    "claude.md": TargetKind.AGENT_RULES,
    "claude.local.md": TargetKind.AGENT_RULES,
    "agents.md": TargetKind.AGENT_RULES,
    "agent.md": TargetKind.AGENT_RULES,
    "gemini.md": TargetKind.AGENT_RULES,
    ".cursorrules": TargetKind.AGENT_RULES,
    ".windsurfrules": TargetKind.AGENT_RULES,
    ".clinerules": TargetKind.AGENT_RULES,
    ".roorules": TargetKind.AGENT_RULES,
    "copilot-instructions.md": TargetKind.AGENT_RULES,
    ".aider.conf.yml": TargetKind.AGENT_RULES,
}

EXACT_SKILL_NAMES = {
    "skill.md": TargetKind.SKILL,
}

EXACT_MCP_NAMES = {
    "mcp.json": TargetKind.MCP_MANIFEST,
    ".mcp.json": TargetKind.MCP_MANIFEST,
    "mcp_config.json": TargetKind.MCP_MANIFEST,
    "mcp-config.json": TargetKind.MCP_MANIFEST,
    "claude_desktop_config.json": TargetKind.MCP_MANIFEST,
    "tools.json": TargetKind.MCP_MANIFEST,
}

EXACT_PLUGIN_NAMES = {
    "plugin.json": TargetKind.PLUGIN_MANIFEST,
    "marketplace.json": TargetKind.PLUGIN_MANIFEST,
}

TEXT_EXTENSIONS_ALL_MODE = {
    ".md",
    ".mdc",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".prompt",
}


def _looks_like_mcp_json(content: str) -> bool:
    """Heuristically verify whether a JSON file contains MCP servers or agent tool schemas."""
    try:
        data = json.loads(content)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    if "mcpServers" in data or "mcp_servers" in data:
        return True
    if "servers" in data and isinstance(data["servers"], dict):
        return True
    tools = data.get("tools")
    if isinstance(tools, list) and tools and isinstance(tools[0], dict):
        first = tools[0]
        if any(k in first for k in ("inputSchema", "input_schema", "parameters", "description")):
            return True
    return False


def classify_path(rel_posix: str, content: str | None = None) -> TargetKind | None:
    """Classify a relative POSIX path into a TargetKind, or None if not an agent/MCP asset."""
    lower = rel_posix.lower()
    parts = lower.split("/")
    name = parts[-1]

    if name in EXACT_SKILL_NAMES:
        return TargetKind.SKILL
    if name in EXACT_AGENT_RULE_NAMES:
        return TargetKind.AGENT_RULES
    if name in EXACT_MCP_NAMES:
        return TargetKind.MCP_MANIFEST
    if name in EXACT_PLUGIN_NAMES:
        return TargetKind.PLUGIN_MANIFEST

    # Directory-scoped conventions across Cursor, Claude Code, Windsurf, Cline, Copilot, Codex, Antigravity
    if len(parts) >= 2:
        joined = "/".join(parts)
        if ".cursor/rules/" in joined and name.endswith((".mdc", ".md")):
            return TargetKind.AGENT_RULES
        if ".windsurf/rules/" in joined and name.endswith((".md", ".mdc")):
            return TargetKind.AGENT_RULES
        if ".clinerules/" in joined and name.endswith((".md", ".txt")):
            return TargetKind.AGENT_RULES
        if ".roo/rules/" in joined and name.endswith((".md", ".txt")):
            return TargetKind.AGENT_RULES
        if ".github/instructions/" in joined and name.endswith(".md"):
            return TargetKind.AGENT_RULES
        if ".claude/" in joined and name.endswith(".md"):
            return TargetKind.SKILL
        if ".claude/" in joined and name in ("settings.json", "settings.local.json"):
            return TargetKind.MCP_MANIFEST
        if "/skills/" in f"/{joined}" and name.endswith(".md"):
            return TargetKind.SKILL
        if "/prompts/" in f"/{joined}" and name.endswith((".md", ".txt", ".prompt")):
            return TargetKind.PROMPT

    if name.endswith(".instructions.md"):
        return TargetKind.AGENT_RULES

    if name.endswith(".json") and ("mcp" in name or "tool" in name):
        if content is None or _looks_like_mcp_json(content):
            return TargetKind.MCP_MANIFEST

    return None


def _decode_bytes(raw: bytes) -> str | None:
    """Decode UTF-8/UTF-16/UTF-32 text bytes, returning None only for genuine binary blobs."""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    # Strip occasional injected NUL bytes in text files, while still skipping dense binary blobs
    head = raw[:4096]
    if head and head.count(b"\x00") > max(4, len(head) // 10):
        return None
    return raw.replace(b"\x00", b"").decode("utf-8", errors="replace")


def _read_target(file_path: Path, rel_path: str, kind: TargetKind, root: Path | None = None) -> DiscoveredTarget | None:
    try:
        if root is not None and file_path.is_symlink():
            if not file_path.resolve().is_relative_to(root):
                return None
        with file_path.open("rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None

    if len(raw) > MAX_FILE_BYTES:
        raw = raw[:MAX_FILE_BYTES]

    content = _decode_bytes(raw)
    if content is None:
        return None

    return DiscoveredTarget(
        path=str(file_path),
        rel_path=rel_path,
        kind=kind,
        content=content,
        raw_bytes=raw,
    )


def discover_targets(
    target_path: Path,
    policy: PolicyConfig | None = None,
    scan_all: bool = False,
) -> list[DiscoveredTarget]:
    """Discover scannable agent skills, rules, prompts, and MCP manifests."""
    resolved = target_path.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {target_path}")

    if resolved.is_file():
        rel = resolved.name
        with resolved.open("rb") as fh:
            raw_preview = fh.read(MAX_FILE_BYTES + 1)
        if len(raw_preview) > MAX_FILE_BYTES:
            raw_preview = raw_preview[:MAX_FILE_BYTES]
        text = _decode_bytes(raw_preview)
        if text is None:
            return []
        kind = classify_path(rel, text)
        if kind is None:
            if resolved.suffix.lower() == ".json" and _looks_like_mcp_json(text):
                kind = TargetKind.MCP_MANIFEST
            elif resolved.suffix.lower() in (".md", ".mdc", ".txt", ".prompt"):
                kind = TargetKind.SKILL
            else:
                kind = TargetKind.UNKNOWN
        return [
            DiscoveredTarget(
                path=str(resolved),
                rel_path=rel,
                kind=kind,
                content=text,
                raw_bytes=raw_preview,
            )
        ]

    discovered: list[DiscoveredTarget] = []
    for dirpath, dirnames, filenames in os.walk(resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            rel_posix = full.relative_to(resolved).as_posix()

            if policy and policy.is_path_ignored(rel_posix):
                continue

            kind = classify_path(rel_posix)
            if kind is None and scan_all:
                if full.suffix.lower() in TEXT_EXTENSIONS_ALL_MODE:
                    kind = TargetKind.UNKNOWN
                else:
                    continue
            if kind is None:
                continue

            target = _read_target(full, rel_posix, kind, root=resolved)
            if target is None:
                continue

            # Refine JSON classification once content is loaded
            if target.kind == TargetKind.MCP_MANIFEST and full.suffix.lower() == ".json":
                is_claude_settings = ".claude/" in rel_posix.lower() and full.name.lower() in (
                    "settings.json",
                    "settings.local.json",
                )
                # Keep explicit MCP filenames & Claude settings; for heuristic matches ensure valid JSON/MCP shape
                if (
                    full.name.lower() not in EXACT_MCP_NAMES
                    and not is_claude_settings
                    and not _looks_like_mcp_json(target.content)
                ):
                    if not scan_all:
                        continue
                    target.kind = TargetKind.UNKNOWN
            elif target.kind == TargetKind.UNKNOWN and full.suffix.lower() == ".json":
                if _looks_like_mcp_json(target.content):
                    target.kind = TargetKind.MCP_MANIFEST

            discovered.append(target)

    discovered.sort(key=lambda t: t.rel_path)
    return discovered
