# IDE Extension Security

Evidence-first security scanner for VS Code-compatible extensions and JetBrains plugins. It inventories installed extensions, scores risky behavior, serves a Next.js web app, exports reports, and exposes read-only MCP tools.

## Quick Start

```bash
cd ide-extension-security
npm install
npm test
npm run scan
npm run dev
```

Open the app URL printed by the command. The website scans real installed IDE extensions from known VS Code-compatible and JetBrains locations, supports selected-path scans, imports/exports reports, and shows analytics for the classification metrics.

## CLI

```bash
node ./bin/ide-sec.js scan --fixtures --out scan-report.json
node ./bin/ide-sec.js scan --path ~/.vscode/extensions --out local-report.json
node ./bin/ide-sec.js scan --all --out local-report.json
node ./bin/ide-sec.js inventory --all
node ./bin/ide-sec.js dashboard --port 4177
```

The scanner defaults to metadata, manifests, hashes, and static feature extraction. It does not upload code or contact a cloud service in this implementation.

## Website

The website is a multi-route Next.js app:

- `/` analytics dashboard with severity, verdict, capability, and finding-category charts.
- `/scan` installed extension discovery, selected extension scanning, custom path scanning, and report import/export.
- `/extensions` searchable extension inventory with per-extension score, verdict, evidence, and metrics.
- `/metrics` classification model and false-positive controls.

API routes:

- `POST /api/scan` with `{ "mode": "local" | "paths", "paths": [] }`
- `GET /api/inventory`

The UI uses a white operational dashboard, charts, severity filters, report import/export, evidence drilldowns, and explicit verdicts:

- `clean`: no risky static indicators found.
- `review`: risky capability exists, but no malicious chain is proven.
- `suspicious`: correlated evidence requires immediate review.
- `malicious`: reserved for direct destructive/exfiltration evidence chains.

Local helper scripts:

```bash
./scripts/install.sh ./scan-report.json
```

```powershell
.\scripts\install.ps1 .\scan-report.json
```

## MCP

```bash
node ./bin/ide-sec-mcp.js
```

Supported read-only tools:

- `list_installed_ide_extensions`
- `scan_extension`
- `get_extension_risk_report`
- `compare_extension_versions`
- `explain_finding`
- `export_report`

## Severity Policy

`CRITICAL` and `HIGH` require direct evidence chains. Risky behavior without proof of harm is classified as `MEDIUM`, `LOW`, or `INFO`.

- `CRITICAL`: confirmed destructive behavior, credential exfiltration, known malware indicator.
- `HIGH`: multiple linked signals such as secret access plus outbound network plus process execution.
- `MEDIUM`: powerful behavior requiring review, including process execution, native binaries, broad file access, obfuscation, unknown network egress.
- `LOW`: hygiene/reputation risk.
- `INFO`: inventory and capability observations.
