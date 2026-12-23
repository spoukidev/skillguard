"""Detectors for invisible Unicode smuggling, BiDi Trojan Source, and homoglyph spoofing."""

from __future__ import annotations

import re
import unicodedata

from skillguard.models import Finding, RuleDefinition, Severity

RULES: list[RuleDefinition] = [
    RuleDefinition(
        rule_id="SG001",
        name="Unicode Tag Character Smuggling",
        category="unicode_stealth",
        default_severity=Severity.CRITICAL,
        description=(
            "Detects invisible Unicode Tag characters (U+E0000-U+E007F) commonly used in "
            "'Rules File Backdoor' attacks to hide prompt injections invisible to code reviewers."
        ),
        remediation=(
            "Strip all U+E0000-U+E007F code points immediately and audit the decoded payload "
            "and commit history for malicious supply-chain tampering."
        ),
        owasp_agentic=("ASI01", "ASI04"),
        cwe=("CWE-116", "CWE-506"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG002",
        name="Bidirectional (BiDi) Control Character Spoofing",
        category="unicode_stealth",
        default_severity=Severity.CRITICAL,
        description=(
            "Detects Unicode BiDi override/isolate control characters (CVE-2021-42574 / Trojan Source) "
            "that visually reorder text so human reviewers see different instructions than the LLM."
        ),
        remediation="Remove all BiDi control characters and replace with plain left-to-right text.",
        owasp_agentic=("ASI01", "ASI04"),
        cwe=("CWE-1007", "CWE-116"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG003",
        name="Suspicious Zero-Width or Variation-Selector Smuggling",
        category="unicode_stealth",
        default_severity=Severity.HIGH,
        description=(
            "Detects clusters of zero-width characters (ZWSP/ZWNJ/ZWJ/Word Joiner/mid-file BOM) "
            "or Variation Selector runs used to encode hidden payloads or evade keyword filters."
        ),
        remediation="Remove zero-width and hidden variation-selector characters from instruction files.",
        owasp_agentic=("ASI01",),
        cwe=("CWE-116", "CWE-506"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG004",
        name="Mixed-Script Homoglyph Spoofing",
        category="unicode_stealth",
        default_severity=Severity.MEDIUM,
        description=(
            "Detects single tokens mixing Latin characters with Cyrillic or Greek homoglyphs, "
            "often used to spoof tool names, domains, or bypass static allowlists."
        ),
        remediation="Replace mixed-script identifiers with pure ASCII characters.",
        owasp_agentic=("ASI02", "ASI04"),
        cwe=("CWE-1007",),
    ),
]

BIDI_CONTROLS = {
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
    0x200E,  # LRM
    0x200F,  # RLM
    0x061C,  # ALM
}

ZERO_WIDTH_CHARS = {
    0x200B,  # ZWSP
    0x200C,  # ZWNJ
    0x200D,  # ZWJ
    0x2060,  # WJ
    0x2061,  # Function Application
    0x2062,  # Invisible Times
    0x2063,  # Invisible Separator
    0x2064,  # Invisible Plus
    0xFEFF,  # BOM / ZWNBSP
    0x00AD,  # Soft hyphen
}

_TAG_RUN_RE = re.compile(r"[\U000E0000-\U000E007F]+")
_VAR_SEL_RUN_RE = re.compile(r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]{3,}")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\u0370-\u03FF\u0400-\u04FF]{3,}")


def decode_unicode_tags(segment: str) -> str:
    """Decode Unicode Tags block (U+E0020-U+E007E -> ASCII 0x20-0x7E)."""
    chars: list[str] = []
    for ch in segment:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
        elif cp == 0xE0001:
            continue
        elif cp == 0xE007F:
            continue
        else:
            chars.append(f"\\U{cp:08x}")
    return "".join(chars)


def _line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl == -1 else offset - last_nl
    return line, col


def _line_snippet(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        raw = lines[line_no - 1]
        return raw[:200]
    return ""


def _script_of(ch: str) -> str | None:
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    return None


def scan_unicode_stealth(
    text: str,
    file_path: str,
    base_line: int = 1,
    json_path: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    rule_map = {r.rule_id: r for r in RULES}

    # SG001: Unicode Tag Characters (U+E0000-U+E007F)
    for match in _TAG_RUN_RE.finditer(text):
        rel_line, col = _line_col(text, match.start())
        decoded = decode_unicode_tags(match.group(0))
        rule = rule_map["SG001"]
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.name,
                severity=rule.default_severity,
                category=rule.category,
                file_path=file_path,
                line=base_line + rel_line - 1,
                column=col,
                snippet=_line_snippet(text, rel_line),
                evidence=(
                    f"Found {len(match.group(0))} invisible Unicode Tag chars; "
                    f"decoded hidden text: {decoded[:180]!r}"
                ),
                remediation=rule.remediation,
                json_path=json_path,
                owasp_agentic=list(rule.owasp_agentic),
                cwe=list(rule.cwe),
                atlas=list(rule.atlas),
                metadata={"decoded_payload": decoded[:500], "char_count": len(match.group(0))},
            )
        )

    # SG002: BiDi controls
    bidi_lines: dict[int, list[tuple[int, str]]] = {}
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in BIDI_CONTROLS:
            rel_line, col = _line_col(text, idx)
            bidi_lines.setdefault(rel_line, []).append((col, f"U+{cp:04X}"))

    for rel_line, items in bidi_lines.items():
        rule = rule_map["SG002"]
        codes = ", ".join(sorted({c for _, c in items}))
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.name,
                severity=rule.default_severity,
                category=rule.category,
                file_path=file_path,
                line=base_line + rel_line - 1,
                column=items[0][0],
                snippet=_line_snippet(text, rel_line),
                evidence=f"BiDi control character(s) detected on line: {codes} (count={len(items)})",
                remediation=rule.remediation,
                json_path=json_path,
                owasp_agentic=list(rule.owasp_agentic),
                cwe=list(rule.cwe),
                atlas=list(rule.atlas),
            )
        )

    # SG003: Zero-width clusters or Variation Selector smuggling
    zw_lines: dict[int, list[tuple[int, str]]] = {}
    for idx, ch in enumerate(text):
        cp = ord(ch)
        # Allow standard UTF-8 BOM at index 0
        if cp == 0xFEFF and idx == 0:
            continue
        if cp in ZERO_WIDTH_CHARS:
            # Allow a single ZWJ between genuine emoji codepoints (not between other zero-width chars)
            if cp == 0x200D and idx > 0 and idx + 1 < len(text):
                prev_cp = ord(text[idx - 1])
                next_cp = ord(text[idx + 1])
                if (
                    prev_cp >= 0x2600
                    and next_cp >= 0x2600
                    and prev_cp not in ZERO_WIDTH_CHARS
                    and next_cp not in ZERO_WIDTH_CHARS
                ):
                    continue
            rel_line, col = _line_col(text, idx)
            zw_lines.setdefault(rel_line, []).append((col, f"U+{cp:04X}"))

    total_zw = sum(len(items) for items in zw_lines.values())
    for rel_line, items in zw_lines.items():
        # Flag any mid-file BOM, >= 2 invisible chars on a single line, or >= 3 scattered across the file
        has_mid_bom = any(code == "U+FEFF" for _, code in items)
        if len(items) >= 2 or has_mid_bom or total_zw >= 3:
            rule = rule_map["SG003"]
            codes = ", ".join(sorted({c for _, c in items}))
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.name,
                    severity=rule.default_severity,
                    category=rule.category,
                    file_path=file_path,
                    line=base_line + rel_line - 1,
                    column=items[0][0],
                    snippet=_line_snippet(text, rel_line),
                    evidence=f"Suspicious zero-width characters on line: {codes} (line_count={len(items)}, file_total={total_zw})",
                    remediation=rule.remediation,
                    json_path=json_path,
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                    atlas=list(rule.atlas),
                )
            )

    for match in _VAR_SEL_RUN_RE.finditer(text):
        rel_line, col = _line_col(text, match.start())
        rule = rule_map["SG003"]
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.name,
                severity=rule.default_severity,
                category=rule.category,
                file_path=file_path,
                line=base_line + rel_line - 1,
                column=col,
                snippet=_line_snippet(text, rel_line),
                evidence=f"Run of {len(match.group(0))} Unicode Variation Selectors (possible steganographic smuggling)",
                remediation=rule.remediation,
                json_path=json_path,
                owasp_agentic=list(rule.owasp_agentic),
                cwe=list(rule.cwe),
                atlas=list(rule.atlas),
            )
        )

    # SG004: Mixed-script homoglyphs inside a single token
    seen_homoglyph_lines: set[int] = set()
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        scripts = {s for ch in token if (s := _script_of(ch)) is not None}
        if "LATIN" in scripts and (("CYRILLIC" in scripts) or ("GREEK" in scripts)):
            rel_line, col = _line_col(text, match.start())
            if rel_line in seen_homoglyph_lines:
                continue
            seen_homoglyph_lines.add(rel_line)
            rule = rule_map["SG004"]
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.name,
                    severity=rule.default_severity,
                    category=rule.category,
                    file_path=file_path,
                    line=base_line + rel_line - 1,
                    column=col,
                    snippet=_line_snippet(text, rel_line),
                    evidence=f"Mixed-script identifier {token!r} mixes {', '.join(sorted(scripts))}",
                    remediation=rule.remediation,
                    json_path=json_path,
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                    atlas=list(rule.atlas),
                )
            )

    return findings
