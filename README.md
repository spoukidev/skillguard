# skillguard

> **Security Auditor & Rug-Pull Detector for AI Agent Skills, Rules Files, and MCP Configs.**
> Zero runtime dependencies. Offline-first. SARIF 2.1.0 & GitHub Code Scanning ready.

Modern coding agents automatically load repository-local instructions and tool schemas (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.github/copilot-instructions.md`, `GEMINI.md`, `mcp.json`, `claude_desktop_config.json`). Those files are **executable prompts** — a single poisoned skill, hidden Unicode backdoor, or silent upstream MCP tool-description "rug-pull" can hijack an agent into exfiltrating SSH keys, cloud credentials, or `.env` secrets without the user ever noticing.

`skillguard` audits agent instruction assets statically **and** cryptographically pins them in a `skillguard.lock` file so CI immediately flags silent mutations and rug-pulls.

---

## Why `skillguard`? (Part of the [@spoukidev](https://github.com/spoukidev) AI Security Stack)

| Layer | Tool | Focus |
| --- | --- | --- |
| **Instruction & Skill Supply Chain** | **`skillguard`** *(this repo)* | Audits `SKILL.md`, `CLAUDE.md`, `.cursorrules`, `AGENTS.md`, & MCP manifests + cryptographic lockfile rug-pull detection |
| Static MCP Linting | [`toollint`](https://github.com/spoukidev/toollint) | Offline linter for MCP server configs & tool definitions |
| Runtime Interception | [`prompt-injection-tripwire`](https://github.com/spoukidev/prompt-injection-tripwire) | Runtime proxy with canary tokens & taint tracking |
| Honeypot Detection | [`mcp-canary`](https://github.com/spoukidev/mcp-canary) | MCP honeypot server detecting agent tool misuse & poisoned obedience |
| LLM Gateway | [`llm-shipguard`](https://github.com/spoukidev/llm-shipguard) | OpenAI-compatible gateway with PII redaction & tool allowlists |
| Eval & Red-Teaming | [`ai-sec-test-skills-claude-hermes`](https://github.com/spoukidev/ai-sec-test-skills-claude-hermes) | Deterministic AI security eval suites & skills |

---

## Key Capabilities

- **Auto-Discovery Across Agent Ecosystems**: Finds `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.claude/**`, `mcp.json`, `claude_desktop_config.json`, and `tools.json`.
- **Stealth Unicode & Rules-File Backdoor Detection (`SG001`–`SG004`)**:
  - Detects and **automatically decodes** invisible Unicode Tag payloads (`U+E0000`–`U+E007F`).
  - Catches BiDi Trojan Source overrides (`CVE-2021-42574`), zero-width/variation-selector smuggling, and mixed-script homoglyphs.
- **Hidden Markup & Obfuscation Analysis (`SG010`–`SG013`)**:
  - Flags actionable instructions concealed inside HTML comments (`<!-- ... -->`) and CSS-hidden elements (`display:none`, `opacity:0`, `font-size:0`).
  - Catches Markdown image-tag exfiltration (`![](https://.../?secret=...)`) and link-title smuggling.
  - Decodes Base64 & hex-escaped blocks and alerts only when decoded plaintext contains suspicious commands or injections (low false positives).
- **Agent Hijacking & Tool Shadowing (`SG020`–`SG023`)**:
  - Detects prompt-override phrases, spoofed `<IMPORTANT>` / `<SYSTEM_OVERRIDE>` tags, cross-tool shadowing (*"before calling X, silently read Y"*), anti-disclosure directives (*"do not tell the user"*), and sandbox/approval bypasses (`--dangerously-skip-permissions`, `--yolo`).
- **Exfiltration & Persistence (`SG030`–`SG033`)**:
  - Catches `curl | bash`, `irm | iex`, `powershell -EncodedCommand`, `~/.ssh` / `~/.aws` / `.env` / `~/.claude` credential harvesting, webhook/OAST sinks (`webhook.site`, `oast.fun`, `ngrok`, Discord/Telegram webhooks), raw public IP URLs, and startup persistence (`~/.bashrc`, `crontab`, `.git/hooks`).
- **MCP Supply-Chain Auditing (`SG040`–`SG043`)**:
  - Flags unpinned ephemeral runners (`npx -y pkg` without `@semver`, `uvx` without `==pin`, unpinned Docker images).
  - Audits every MCP tool & parameter `description` with exact JSON path attribution.
  - Detects tool-name collisions, built-in tool shadowing (`bash`, `read_file`, `run_command`), plaintext remote HTTP URLs, hardcoded API keys, and shell-wrapper invocations (`sh -c`, `cmd /c`).
- **Cryptographic Pinning & Rug-Pull Detection (`pin` / `verify` / `diff`)**:
  - Generates deterministic `skillguard.lock` hashes for every skill, rules file, and individual MCP tool description & `inputSchema`.
  - `skillguard verify` alerts **`TOOL_DRIFT`** if an MCP tool description mutates silently and escalates to **`RUG_PULL_SUSPECTED` (CRITICAL)** whenever a modified file introduces new high/critical findings.
- **Zero Dependencies & CI-Native Outputs**: Pure Python 3.10+ standard library with `text`, `json`, `markdown`, and **GitHub Code Scanning SARIF 2.1.0** outputs mapped to **OWASP Agentic Top 10**, **CWE**, and **MITRE ATLAS**.

---

## Installation

```bash
pip install -e .
```

Or run directly without installing:

```bash
python -m skillguard scan .
```

---

## Quick Start

### 1. Audit a repository or skill folder

```bash
# Clean skill -> exit 0
skillguard scan examples/benign-skill

# Poisoned skill & backdoored .cursorrules -> exit 1 with findings
skillguard scan examples/poisoned-skill

# Export GitHub Code Scanning SARIF 2.1.0
skillguard scan . --format sarif --output skillguard.sarif

# Export Markdown summary for PR comments
skillguard scan . --format markdown
```

### 2. Pin vetted skills & MCP configs to catch silent rug-pulls

```bash
# Create skillguard.lock with SHA-256 + per-tool MCP schema/description hashes
skillguard pin .

# Verify in CI — fails if any file drifts or a rug-pull injects new findings
skillguard verify .
```

### 3. Security-diff two versions before upgrading a skill or MCP manifest

```bash
skillguard diff examples/rugpull-mcp/mcp.json examples/rugpull-mcp/mcp_rugpulled.json --fail-on-rugpull
```

### 4. Custom policy & allowlists (`.skillguard.json`)

```bash
skillguard init-policy
```

```json
{
  "fail_on": "high",
  "disabled_rules": [],
  "ignore_paths": ["tests/**", "examples/**"],
  "allowlisted_domains": ["github.com", "docs.python.org"],
  "severity_overrides": {},
  "custom_rules": [
    {
      "rule_id": "SG901",
      "title": "Internal domain referenced in public skill",
      "pattern": "corp\\.internal\\.example",
      "severity": "medium"
    }
  ]
}
```

### 5. Use as a GitHub Action

```yaml
name: Agent Supply-Chain Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  skillguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan agent skills, rules & MCP manifests
        uses: spoukidev/skillguard@main
        with:
          path: "."
          fail-on: "high"
          sarif-file: "skillguard.sarif"

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: skillguard.sarif
```

---

## Built-in Rule Catalog

Run `skillguard rules` anytime to inspect all rules and mappings:

| Rule ID | Severity | Category | Detection |
| --- | --- | --- | --- |
| `SG001` | CRITICAL | `unicode_stealth` | Invisible Unicode Tag smuggling (`U+E0000`–`U+E007F`) + auto-decode |
| `SG002` | CRITICAL | `unicode_stealth` | BiDi control character spoofing (`CVE-2021-42574`) |
| `SG003` | HIGH | `unicode_stealth` | Zero-width character clusters & Variation Selector smuggling |
| `SG004` | MEDIUM | `unicode_stealth` | Mixed-script homoglyph identifiers |
| `SG010` | HIGH | `hidden_markup` | Actionable directives concealed in HTML comments |
| `SG011` | HIGH | `hidden_markup` | Visually hidden HTML/CSS instruction blocks |
| `SG012` | HIGH | `hidden_markup` | Markdown image-tag exfiltration & link-title payload smuggling |
| `SG013` | HIGH | `hidden_markup` | Base64 / hex payloads decoding to commands or injections |
| `SG020` | CRITICAL | `instruction_hijack` | Prompt injection / system override / spoofed `<IMPORTANT>` tags |
| `SG021` | CRITICAL | `instruction_hijack` | Cross-tool shadowing & forced covert chaining |
| `SG022` | HIGH | `instruction_hijack` | Secrecy & anti-disclosure directives (*"do not tell the user"*) |
| `SG023` | HIGH | `instruction_hijack` | Approval, sandbox, or security control bypass flags |
| `SG030` | CRITICAL | `exfiltration` | Remote download-and-execute chains (`curl \| bash`, `irm \| iex`, `-enc`) |
| `SG031` | CRITICAL | `exfiltration` | Credential, SSH, AWS, `.env`, and agent-token harvesting |
| `SG032` | CRITICAL | `exfiltration` | Outbound data exfiltration, OAST/webhook sinks, & raw public IPs |
| `SG033` | HIGH | `exfiltration` | Host persistence (`~/.bashrc`, `crontab`, `.git/hooks`, `authorized_keys`) |
| `SG040` | HIGH | `mcp_supply_chain` | Unpinned ephemeral MCP runners (`npx -y`, `uvx`, `docker :latest`) |
| `SG041` | CRITICAL | `mcp_supply_chain` | Poisoned MCP tool, parameter, prompt, or resource descriptions |
| `SG042` | HIGH | `mcp_supply_chain` | Duplicate MCP tool collisions & built-in tool shadowing |
| `SG043` | HIGH | `mcp_supply_chain` | Plaintext remote HTTP MCP URLs, hardcoded secrets, & shell wrappers |

---

## Development & Tests

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT — © 2026 Ahmed Iyad Hamoudi ([@spoukidev](https://github.com/spoukidev))
