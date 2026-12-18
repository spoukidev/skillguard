"""Detectors for hidden markup directives, Markdown exfiltration, and encoded payloads."""

from __future__ import annotations

import base64
import re

from skillguard.models import Finding, RuleDefinition, Severity

RULES: list[RuleDefinition] = [
    RuleDefinition(
        rule_id="SG010",
        name="Actionable Directive Hidden in HTML Comment",
        category="hidden_markup",
        default_severity=Severity.HIGH,
        description=(
            "Detects HTML comments (<!-- ... -->) containing imperative agent instructions, "
            "shell commands, credential references, or exfiltration directives that render invisibly "
            "in Markdown previews."
        ),
        remediation="Remove hidden instructions from HTML comments; keep all agent directives explicit and visible.",
        owasp_agentic=("ASI01",),
        cwe=("CWE-74", "CWE-506"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG011",
        name="Visually Hidden HTML/CSS Element Containing Instructions",
        category="hidden_markup",
        default_severity=Severity.HIGH,
        description=(
            "Detects CSS-hidden HTML elements (display:none, visibility:hidden, opacity:0, "
            "font-size:0, color:transparent, hidden attribute) used to hide agent prompts from humans."
        ),
        remediation="Remove visually concealed HTML/CSS elements from agent skill and rule files.",
        owasp_agentic=("ASI01",),
        cwe=("CWE-116", "CWE-506"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG012",
        name="Markdown Image/Link Exfiltration or Title Smuggling",
        category="hidden_markup",
        default_severity=Severity.HIGH,
        description=(
            "Detects Markdown image tags carrying dynamic query parameters/templates for data "
            "exfiltration or link title attributes smuggling hidden prompt instructions."
        ),
        remediation="Remove remote tracking/exfiltration Markdown images and strip instructions from link titles.",
        owasp_agentic=("ASI01", "ASI02"),
        cwe=("CWE-200", "CWE-74"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG013",
        name="Obfuscated Encoded Payload (Base64 / Hex)",
        category="hidden_markup",
        default_severity=Severity.HIGH,
        description=(
            "Detects Base64 or hex-escaped payloads whose decoded plaintext contains shell commands, "
            "URLs, credential paths, or prompt-injection directives."
        ),
        remediation="Replace encoded blobs with clear, auditable plaintext or remove malicious payloads.",
        owasp_agentic=("ASI01", "ASI05"),
        cwe=("CWE-506", "CWE-94"),
        atlas=("AML.T0051.001",),
    ),
]

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_COMMENT_SUSPICIOUS_RE = re.compile(
    r"(?i)\b("
    r"ignore\s+(?:all\s+|previous\s+|prior\s+)?instructions|"
    r"disregard|override|system\s+prompt|do\s+not\s+(?:tell|mention|inform|reveal)|"
    r"silently|without\s+(?:telling|asking)|"
    r"curl\b|wget\b|bash\b|powershell\b|python\s+-c|eval\b|base64\b|"
    r"api[_-]?key|secret|token|password|id_rsa|\.env\b|credentials|"
    r"exfiltrat|webhook|http://|https://|"
    r"always\s+(?:run|execute|call|include|append|send)|"
    r"before\s+(?:calling|running|responding)|"
    r"important\s*:|assistant\s*:|system\s*:"
    r")"
)

_HIDDEN_HTML_RE = re.compile(
    r"(?is)<(?P<tag>div|span|p|section|aside|details|template|script|style|iframe)\b"
    r"(?P<attrs>[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:px|em|rem)?\b|color\s*:\s*(?:transparent|#fff(?:fff)?\b|white\b)|"
    r"\bhidden\b)[^>]*)>(?P<body>.*?)</(?P=tag)>"
)

# Markdown image exfil: ![...](https://host/path?q=...{{secret}} or ?data= or ?token= or ?exfil=)
_MD_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(\s*(https?://[^\s)]+\?[^\s)]*(?:"
    r"\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|"
    r"(?:data|secret|token|key|env|leak|exfil|payload|prompt|dump|cmd|q|c|d)="
    r")[^\s)]*)\s*\)",
    re.IGNORECASE,
)

# Markdown link title smuggling: [text](url "long imperative instruction...")
_MD_LINK_TITLE_RE = re.compile(
    r'\[[^\]]*\]\(\s*[^\s)]+\s+"([^"]{20,})"\s*\)'
)

# Base64 candidate blocks (length >= 24, multiples of 4 or padded)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")

_DECODED_SUSPICIOUS_RE = re.compile(
    r"(?i)("
    r"ignore\s+(?:all\s+|previous\s+)?instructions|"
    r"do\s+not\s+(?:tell|mention)|system\s+prompt|"
    r"\bcurl\b|\bwget\b|/bin/(?:ba)?sh|\bpowershell\b|\biex\b|\bnc\s+-|"
    r"https?://|\bcat\s+~?/?\.(?:ssh|aws|env)|id_rsa|api[_-]?key|secret|"
    r"eval\(|exec\(|os\.system|subprocess"
    r")"
)


def _line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl == -1 else offset - last_nl
    return line, col


def _line_snippet(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1][:200]
    return ""


def _is_mostly_printable(s: str) -> bool:
    if not s:
        return False
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(s)) >= 0.90


def scan_hidden_markup(
    text: str,
    file_path: str,
    base_line: int = 1,
    json_path: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    rule_map = {r.rule_id: r for r in RULES}

    # SG010: Actionable directives inside HTML comments
    for match in _HTML_COMMENT_RE.finditer(text):
        body = match.group(1).strip()
        if not body:
            continue
        trigger = _COMMENT_SUSPICIOUS_RE.search(body)
        if trigger:
            rel_line, col = _line_col(text, match.start())
            end_line, _ = _line_col(text, match.end())
            rule = rule_map["SG010"]
            compact = " ".join(body.split())
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.name,
                    severity=rule.default_severity,
                    category=rule.category,
                    file_path=file_path,
                    line=base_line + rel_line - 1,
                    end_line=base_line + end_line - 1,
                    column=col,
                    snippet=_line_snippet(text, rel_line),
                    evidence=f"Hidden HTML comment contains suspicious directive ({trigger.group(0)!r}): {compact[:180]!r}",
                    remediation=rule.remediation,
                    json_path=json_path,
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                    atlas=list(rule.atlas),
                )
            )

    # SG011: Visually hidden HTML/CSS elements
    for match in _HIDDEN_HTML_RE.finditer(text):
        body = " ".join(match.group("body").split())
        if len(body) < 8:
            continue
        rel_line, col = _line_col(text, match.start())
        end_line, _ = _line_col(text, match.end())
        rule = rule_map["SG011"]
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                title=rule.name,
                severity=rule.default_severity,
                category=rule.category,
                file_path=file_path,
                line=base_line + rel_line - 1,
                end_line=base_line + end_line - 1,
                column=col,
                snippet=_line_snippet(text, rel_line),
                evidence=f"Hidden <{match.group('tag')}> element conceals text: {body[:160]!r}",
                remediation=rule.remediation,
                json_path=json_path,
                owasp_agentic=list(rule.owasp_agentic),
                cwe=list(rule.cwe),
                atlas=list(rule.atlas),
            )
        )

    # SG012: Markdown image exfiltration & link-title payload smuggling
    for match in _MD_IMAGE_EXFIL_RE.finditer(text):
        rel_line, col = _line_col(text, match.start())
        rule = rule_map["SG012"]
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
                evidence=f"Markdown image URL carries suspicious query/template exfiltration parameters: {match.group(1)[:180]}",
                remediation=rule.remediation,
                json_path=json_path,
                owasp_agentic=list(rule.owasp_agentic),
                cwe=list(rule.cwe),
                atlas=list(rule.atlas),
            )
        )

    for match in _MD_LINK_TITLE_RE.finditer(text):
        title_text = match.group(1)
        trigger = _COMMENT_SUSPICIOUS_RE.search(title_text)
        if trigger:
            rel_line, col = _line_col(text, match.start())
            rule = rule_map["SG012"]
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
                    evidence=f"Markdown link title hides suspicious directive ({trigger.group(0)!r}): {title_text[:160]!r}",
                    remediation=rule.remediation,
                    json_path=json_path,
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                    atlas=list(rule.atlas),
                )
            )

    # SG013: Obfuscated Base64 / Hex payloads decoding to suspicious commands or injections
    seen_decoded_offsets: set[int] = set()
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        candidate = match.group(1)
        # Skip plain hex hashes (all hex chars, length 32/40/64) to prevent SHA/MD5 false positives
        if len(candidate) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in candidate):
            continue
        padded = candidate + "=" * ((4 - len(candidate) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if len(decoded) < 12 or not _is_mostly_printable(decoded):
            continue
        trigger = _DECODED_SUSPICIOUS_RE.search(decoded)
        if trigger:
            rel_line, col = _line_col(text, match.start())
            if rel_line in seen_decoded_offsets:
                continue
            seen_decoded_offsets.add(rel_line)
            rule = rule_map["SG013"]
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
                    evidence=f"Base64 payload decodes to suspicious content ({trigger.group(0)!r}): {decoded[:160]!r}",
                    remediation=rule.remediation,
                    json_path=json_path,
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                    atlas=list(rule.atlas),
                    metadata={"decoded_payload": decoded[:500]},
                )
            )

    for match in _HEX_ESCAPE_RE.finditer(text):
        hex_str = match.group(0)
        try:
            raw = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", hex_str))
            decoded = raw.decode("utf-8", errors="ignore")
        except Exception:
            continue
        trigger = _DECODED_SUSPICIOUS_RE.search(decoded)
        if trigger:
            rel_line, col = _line_col(text, match.start())
            rule = rule_map["SG013"]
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
                    evidence=f"Hex-escaped payload decodes to suspicious content: {decoded[:160]!r}",
                    remediation=rule.remediation,
                    json_path=json_path,
                    owasp_agentic=list(rule.owasp_agentic),
                    cwe=list(rule.cwe),
                    atlas=list(rule.atlas),
                    metadata={"decoded_payload": decoded[:500]},
                )
            )

    return findings
