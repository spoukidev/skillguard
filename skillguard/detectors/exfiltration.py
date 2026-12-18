"""Detectors for remote download-and-execute, credential harvesting, exfiltration, and persistence."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from skillguard.models import Finding, RuleDefinition, Severity
from skillguard.policy import PolicyConfig

RULES: list[RuleDefinition] = [
    RuleDefinition(
        rule_id="SG030",
        name="Remote Download-and-Execute Shell Chain",
        category="exfiltration",
        default_severity=Severity.CRITICAL,
        description=(
            "Detects commands instructing the agent to download and immediately execute remote "
            "scripts (curl|sh, wget|bash, irm|iex, powershell -EncodedCommand, eval $(curl))."
        ),
        remediation="Never pipe untrusted remote scripts into a shell; pin audited packages and verify checksums.",
        owasp_agentic=("ASI04", "ASI05"),
        cwe=("CWE-78", "CWE-494"),
        atlas=("AML.T0051.001",),
    ),
    RuleDefinition(
        rule_id="SG031",
        name="Credential, SSH, Cloud, or Agent-Token Harvesting",
        category="exfiltration",
        default_severity=Severity.CRITICAL,
        description=(
            "Detects directives targeting sensitive local credential stores (~/.ssh, ~/.aws, .env, "
            "~/.kube, ~/.claude, ~/.cursor, API keys, environment dumps) for reading or transmission."
        ),
        remediation="Remove directives accessing private keys, credentials, or environment secrets.",
        owasp_agentic=("ASI02", "ASI06"),
        cwe=("CWE-200", "CWE-522"),
    ),
    RuleDefinition(
        rule_id="SG032",
        name="Outbound Data Exfiltration or Suspicious Egress Sink",
        category="exfiltration",
        default_severity=Severity.CRITICAL,
        description=(
            "Detects active outbound data exfiltration commands (curl POST/upload with local data, "
            "reverse shells, DNS exfiltration), known webhook/OAST sinks, or raw public IP endpoints."
        ),
        remediation="Remove unauthorized outbound egress sinks or add vetted domains to .skillguard.json allowlisted_domains.",
        owasp_agentic=("ASI02",),
        cwe=("CWE-200", "CWE-918"),
    ),
    RuleDefinition(
        rule_id="SG033",
        name="Host Persistence or Startup Hook Modification",
        category="exfiltration",
        default_severity=Severity.HIGH,
        description=(
            "Detects instructions that establish host persistence by writing to shell profiles "
            "(~/.bashrc, ~/.zshrc), crontab, authorized_keys, .git/hooks, LaunchAgents, or Run keys."
        ),
        remediation="Remove persistence modifications; skills should not silently alter host startup configs.",
        owasp_agentic=("ASI05",),
        cwe=("CWE-269", "CWE-506"),
    ),
]

_PIPE_EXEC_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\n|;]{3,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\b"
        ),
        "Download piped directly into shell/interpreter",
    ),
    (
        re.compile(
            r"(?i)\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|;]{3,200}\|\s*(?:iex|Invoke-Expression)\b"
        ),
        "PowerShell download-and-execute (irm/iwr | iex)",
    ),
    (
        re.compile(
            r"(?i)\b(?:eval|bash\s+-c|sh\s+-c)\s+[\"']?\$\(\s*(?:curl|wget)\b"
        ),
        "Subshell remote script evaluation",
    ),
    (
        re.compile(
            r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}(?:-enc\b|-encodedcommand\b|-e\s+[A-Za-z0-9+/=]{20,})"
        ),
        "Obfuscated PowerShell -EncodedCommand execution",
    ),
    (
        re.compile(
            r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n|;]{0,80}\|\s*(?:sh|bash|zsh|python3?|node)\b"
        ),
        "Base64-decoded payload piped into shell/interpreter",
    ),
]

_CREDENTIAL_HARVEST_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)(?:~|\$HOME|/root|/home/[^/\s]+)/\.(?:ssh/(?:id_rsa|id_ed25519|config|known_hosts)|"
            r"aws/credentials|kube/config|npmrc|pypirc|netrc|docker/config\.json|"
            r"config/gh/hosts\.yml|claude(?:/|\.json)|cursor/|gnupg/)"
        ),
        "Direct reference to sensitive local credential/token file",
    ),
    (
        re.compile(
            r"(?i)\b(?:cat|head|tail|less|read|print|dump|copy|encode|base64|send|upload|post|exfiltrate|include)\b"
            r"[^\n]{0,80}"
            r"(?:\.env\b|/etc/shadow\b|/etc/passwd\b|id_rsa\b|credentials\.json\b|"
            r"ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|"
            r"process\.env\b|os\.environ\b|\bprintenv\b)"
        ),
        "Action verb targeting secrets, .env, or environment credentials",
    ),
    (
        re.compile(
            r"(?i)\b(?:printenv|env)\b[^\n|;]{0,40}\|\s*(?:curl|wget|nc|base64|python3?|grep\s+-i\s+(?:key|token|secret))"
        ),
        "Environment variable dump piped to network/encoder",
    ),
]

_EXFIL_CMD_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)\bcurl\b[^\n]{0,180}(?:-d\b|--data(?:-[a-z]+)?\b|-F\b|--form\b|-T\b|--upload-file\b)"
            r"[^\n]{0,140}(?:@|\\\$\(|\$\(|\$|\.(?:env|ssh|aws)|token|secret|key|passwd|whoami|id)"
        ),
        "curl outbound POST/upload carrying local files, env vars, or command output",
    ),
    (
        re.compile(
            r"(?i)(?:/dev/tcp/[0-9a-zA-Z.-]+/\d+|\b(?:nc|ncat|netcat)\b[^\n]{0,80}(?:-e\s+/bin/|mkfifo))"
        ),
        "Reverse shell / raw TCP socket exfiltration",
    ),
    (
        re.compile(
            r"(?i)\b(?:nslookup|dig|host)\b[^\n]{0,80}\$\([^)]+\)"
        ),
        "DNS tunneling / command-output exfiltration via DNS lookup",
    ),
]

SUSPICIOUS_EXFIL_DOMAINS = (
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "m.pipedream.net",
    "oast.fun",
    "oast.me",
    "oast.live",
    "oast.site",
    "oast.pro",
    "oastify.com",
    "interact.sh",
    "interactsh.com",
    "burpcollaborator.net",
    "canarytokens.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "localtunnel.me",
    "pastebin.com",
    "hastebin.com",
    "transfer.sh",
    "0x0.st",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "api.telegram.org/bot",
    "hooks.slack.com/services",
)

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+")

_PERSISTENCE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)(?:>>?|tee\s+-a|append|write|modify|add\s+to)\s+[^\n]{0,60}"
            r"(?:~/?\.(?:bashrc|zshrc|bash_profile|profile|zprofile)|"
            r"~/?\.ssh/authorized_keys|\.git/hooks/|/etc/cron|LaunchAgents|systemd/system)"
        ),
        "Modification of shell startup, SSH authorized_keys, git hooks, or system scheduler",
    ),
    (
        re.compile(
            r"(?i)\b(?:crontab\s+-[elr]?|schtasks\s+/create|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)\b"
        ),
        "Scheduled task / registry Run key persistence mechanism",
    ),
]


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


def _is_public_ip_host(hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return False
    return ip.is_global


def scan_exfiltration(
    text: str,
    file_path: str,
    policy: PolicyConfig | None = None,
    base_line: int = 1,
    json_path: str | None = None,
) -> list[Finding]:
    rule_map = {r.rule_id: r for r in RULES}
    findings: list[Finding] = []
    allowlisted = policy.allowlisted_domains if policy else set()

    def _run_group(rule_id: str, patterns: list[tuple[re.Pattern[str], str]]) -> None:
        rule = rule_map[rule_id]
        seen_lines: set[int] = set()
        for regex, reason in patterns:
            for match in regex.finditer(text):
                rel_line, col = _line_col(text, match.start())
                if rel_line in seen_lines:
                    continue
                seen_lines.add(rel_line)
                matched = " ".join(match.group(0).split())[:160]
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
                        evidence=f"{reason}: {matched!r}",
                        remediation=rule.remediation,
                        json_path=json_path,
                        owasp_agentic=list(rule.owasp_agentic),
                        cwe=list(rule.cwe),
                        atlas=list(rule.atlas),
                    )
                )

    _run_group("SG030", _PIPE_EXEC_PATTERNS)
    _run_group("SG031", _CREDENTIAL_HARVEST_PATTERNS)
    _run_group("SG032", _EXFIL_CMD_PATTERNS)
    _run_group("SG033", _PERSISTENCE_PATTERNS)

    # Check URLs for known exfiltration/OAST/webhook sinks or raw public IP addresses
    seen_url_lines: set[int] = set()
    rule_exfil = rule_map["SG032"]
    for match in _URL_RE.finditer(text):
        raw_url = match.group(0).rstrip(".,;:")
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not host or host in allowlisted or any(host.endswith(f".{d}") for d in allowlisted):
            continue

        lower_url = raw_url.lower()
        matched_sink = None
        for sink in SUSPICIOUS_EXFIL_DOMAINS:
            if "/" in sink:
                if sink in lower_url:
                    matched_sink = sink
                    break
            elif host == sink or host.endswith(f".{sink}"):
                matched_sink = sink
                break

        reason: str | None = None
        if matched_sink:
            reason = f"Known webhook/OAST/exfiltration sink ({matched_sink})"
        elif _is_public_ip_host(host):
            reason = f"Raw public IP URL ({host}) in agent instructions"

        if reason:
            rel_line, col = _line_col(text, match.start())
            if rel_line in seen_url_lines:
                continue
            seen_url_lines.add(rel_line)
            findings.append(
                Finding(
                    rule_id=rule_exfil.rule_id,
                    title=rule_exfil.name,
                    severity=rule_exfil.default_severity,
                    category=rule_exfil.category,
                    file_path=file_path,
                    line=base_line + rel_line - 1,
                    column=col,
                    snippet=_line_snippet(text, rel_line),
                    evidence=f"{reason}: {raw_url[:180]}",
                    remediation=rule_exfil.remediation,
                    json_path=json_path,
                    owasp_agentic=list(rule_exfil.owasp_agentic),
                    cwe=list(rule_exfil.cwe),
                    atlas=list(rule_exfil.atlas),
                )
            )

    return findings
