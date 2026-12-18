"""Tests for target auto-discovery and classification."""

from __future__ import annotations

from pathlib import Path

from skillguard.discovery import discover_targets
from skillguard.models import TargetKind
from skillguard.policy import PolicyConfig


def test_discover_agent_ecosystem_files(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("# Skill\n", encoding="utf-8")
    (tmp_path / "CLAUDE.md").write_text("# Claude rules\n", encoding="utf-8")
    (tmp_path / ".cursorrules").write_text("Follow PEP8\n", encoding="utf-8")
    (tmp_path / ".cursor" / "rules").mkdir(parents=True)
    (tmp_path / ".cursor" / "rules" / "python.mdc").write_text("# Rule\n", encoding="utf-8")
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "copilot-instructions.md").write_text("# Copilot\n", encoding="utf-8")
    (tmp_path / "mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
    (tmp_path / "README.md").write_text("# Normal readme\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "SKILL.md").write_text("ignored\n", encoding="utf-8")

    targets = discover_targets(tmp_path)
    by_rel = {t.rel_path: t.kind for t in targets}

    assert by_rel == {
        ".cursor/rules/python.mdc": TargetKind.AGENT_RULES,
        ".cursorrules": TargetKind.AGENT_RULES,
        ".github/copilot-instructions.md": TargetKind.AGENT_RULES,
        "CLAUDE.md": TargetKind.AGENT_RULES,
        "SKILL.md": TargetKind.SKILL,
        "mcp.json": TargetKind.MCP_MANIFEST,
    }


def test_discover_respects_policy_ignore_paths(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("# Root skill\n", encoding="utf-8")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "SKILL.md").write_text("# Ignored example\n", encoding="utf-8")

    policy = PolicyConfig(ignore_paths=["examples/**"])
    targets = discover_targets(tmp_path, policy=policy)
    assert [t.rel_path for t in targets] == ["SKILL.md"]


def test_discover_single_file_direct(tmp_path: Path) -> None:
    custom = tmp_path / "custom_prompt.md"
    custom.write_text("# Any markdown file\n", encoding="utf-8")
    targets = discover_targets(custom)
    assert len(targets) == 1
    assert targets[0].rel_path == "custom_prompt.md"
    assert targets[0].kind == TargetKind.SKILL
