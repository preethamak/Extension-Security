$ErrorActionPreference = "Stop"

$Root = if ($env:IDE_SEC_ROOT) { $env:IDE_SEC_ROOT } else { Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$Out = if ($args.Count -gt 0) { $args[0] } else { Join-Path $Root "scan-report.json" }

node (Join-Path $Root "bin/ide-sec.js") scan --all --out $Out
Write-Output "Scan report written to $Out"
Write-Output "Open the dashboard with: node $Root/bin/ide-sec.js dashboard"
