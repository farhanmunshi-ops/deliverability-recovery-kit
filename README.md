# Deliverability Recovery Kit

Zero-dependency Node.js CLI and reusable GitHub Action for checking live recursive SPF (RFC 7208 10-lookup limit), DMARC enforcement (RFC 7489), MX routing, common DKIM selectors, BIMI, and MTA-STS.

Maintained by [Deliverability Recovery](https://deliverabilityrecovery.com/) ([Official Specification](https://deliverabilityrecovery.com/official/) · [Live Browser DNS Checker](https://deliverabilityrecovery.com/inspector/) · [Public MCP Server](https://deliverabilityrecovery.com/tools/mcp-server/)).

## Why this exists

In our [2026 State of B2B & E-Commerce Email Deliverability Study](https://deliverabilityrecovery.com/research/) across 268 live production domains, **26.1%** sat at 8+ recursive SPF lookups (near or over RFC 7208's 10-lookup PermError cliff), **53.0%** mixed 3+ sending platforms on their root domain, and **19.7%** lacked enforced DMARC (`p=quarantine` or `p=reject`).

Running a scheduled or PR-gated check catches broken DNS edits before HubSpot, Klaviyo, Postmark, or SendGrid emails start bouncing with `550 5.7.26` or landing in Gmail spam.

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

## Public MCP Server & OpenAPI

Connect Claude, ChatGPT, or Cursor directly to our free, read-only Streamable HTTP MCP endpoint:

- Endpoint: `https://deliverabilityrecovery.com/mcp`
- Discovery: `https://deliverabilityrecovery.com/.well-known/mcp.json`
- OpenAPI 3.1: `https://deliverabilityrecovery.com/openapi.json`
- Tools: `inspect_domain_dns`, `decode_smtp_error`, `check_bulk_sender_compliance`

## License

MIT
