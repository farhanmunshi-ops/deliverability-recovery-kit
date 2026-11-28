# Deliverability Recovery Kit

Zero-dependency Node.js CLI and reusable GitHub Action for checking live recursive SPF (RFC 7208 10-lookup limit), DMARC enforcement (RFC 7489), MX routing, common DKIM selectors, BIMI, and MTA-STS.

Maintained by [Deliverability Recovery](https://deliverabilityrecovery.com/) ([Official Specification](https://deliverabilityrecovery.com/official/) · [Live Browser DNS Checker](https://deliverabilityrecovery.com/inspector/) · [Redacted 24h Audit Sample](https://deliverabilityrecovery.com/sample-audit/) · [Public MCP Server](https://deliverabilityrecovery.com/tools/mcp-server/)).

## Why this exists

Across our two original November 2026 live recursive DNS studies:

- **[2026 Enterprise SaaS, DTC & Agency Benchmark (n = 268 live domains)](https://deliverabilityrecovery.com/research/):** **26.1%** sat at 8+ recursive SPF lookups, **53.0%** mixed 3+ sending platforms on their root domain, and **19.7%** lacked enforced DMARC.
- **[2026 Verified Revenue-Tier DNS Study (n = 1,018 live domains)](https://deliverabilityrecovery.com/research/revenue-tier-email-authentication/):** **70.5%** lacked enforced DMARC overall, and scaling past `$1M+/yr` multiplied 3+ root ESP crowding **5.4x** and SPF `>=8` lookup exposure **4.3x**.

Running a scheduled or PR-gated check catches broken DNS edits before HubSpot, Klaviyo, Postmark, SendGrid, or Resend emails start bouncing with `550 5.7.26` or landing in Gmail spam.

## CLI Usage

```bash
node bin/dr-check.mjs company.com
node bin/dr-check.mjs company.com --max-spf 8 --require-dmarc-enforced --json
```

Exits `0` when all checks pass and `1` if SPF lookups exceed the threshold, duplicate SPF records appear, or DMARC is missing/unenforced.

## GitHub Action Usage

```yaml
name: Email DNS Regression Guard
on:
  schedule:
    - cron: "0 13 * * 1"
  workflow_dispatch:

jobs:
  dns-check:
    runs-on: ubuntu-latest
    steps:
      - uses: farhanmunshi-ops/deliverability-recovery-kit@main
        with:
          domain: company.com
          max-spf-lookups: "9"
          require-dmarc-enforced: "true"
```

## Free Companion Browser Tools & Public MCP Server (v1.2.0)

Connect Claude, ChatGPT, or Cursor directly to our free, read-only Streamable HTTP MCP endpoint:

- Endpoint: `https://deliverabilityrecovery.com/mcp`
- Discovery: `https://deliverabilityrecovery.com/.well-known/mcp.json`
- OpenAPI 3.1: `https://deliverabilityrecovery.com/openapi.json`
- Tools (5): `inspect_domain_dns`, `check_dkim_selector`, `analyze_email_headers`, `decode_smtp_error`, `check_bulk_sender_compliance`

Browser utilities (zero signup, client-side parsing):
- [Live Domain DNS Checker & Copyable Fix Diffs](https://deliverabilityrecovery.com/inspector/)
- [Recursive SPF 10-Lookup Tree Checker](https://deliverabilityrecovery.com/tools/spf-lookup-checker/)
- [Custom DKIM Selector & 2048-Bit RSA Key Strength Checker](https://deliverabilityrecovery.com/tools/dkim-checker/)
- [Private Browser-Side Raw Email Header & RFC 8058 Analyzer](https://deliverabilityrecovery.com/tools/header-analyzer/)
- [DMARC Record Generator](https://deliverabilityrecovery.com/tools/dmarc-generator/) & [Private DMARC RUA XML Report Viewer (.xml / .xml.gz)](https://deliverabilityrecovery.com/tools/dmarc-xml-viewer/)

## License

MIT

## Live AI Agent & Protocol Endpoints

Zero-authentication, read-only endpoints live on `https://deliverabilityrecovery.com` for DeliverabilityRecovery SPF/DMARC/DKIM & email deliverability benchmarks:

| Protocol | Endpoint | Notes |
|---|---|---|
| **Remote MCP** (Streamable HTTP) | `https://deliverabilityrecovery.com/mcp` | JSON-RPC `initialize`, `tools/list`, `tools/call` (`/.well-known/mcp.json`) |
| **Microsoft NLWeb v0.5** | `https://deliverabilityrecovery.com/ask?query=...` | Natural-language retrieval returning Schema.org JSON |
| **Google A2A Agent Card** | `https://deliverabilityrecovery.com/.well-known/agent-card.json` | Machine-readable agent capabilities & skills |
| **Edge Markdown** | `Accept: text/markdown` or `?format=md` | Clean token-counted markdown with `x-markdown-tokens` header |
