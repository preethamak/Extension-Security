#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { scanExtension, scanTargets, discoverLocalInstallations } from "../lib/scanner.js";

let buffer = "";
const lastReports = new Map();

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  buffer += chunk;
  let index;
  while ((index = buffer.indexOf("\n")) >= 0) {
    const line = buffer.slice(0, index).trim();
    buffer = buffer.slice(index + 1);
    if (line) handleLine(line);
  }
});

function handleLine(line) {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    return;
  }

  if (request.method === "initialize") {
    respond(request.id, {
      protocolVersion: "2025-06-18",
      serverInfo: { name: "ide-extension-security", version: "0.1.0" },
      capabilities: { tools: {}, resources: {} }
    });
    return;
  }

  if (request.method === "tools/list") {
    respond(request.id, { tools: tools() });
    return;
  }

  if (request.method === "tools/call") {
    callTool(request.id, request.params?.name, request.params?.arguments ?? {});
    return;
  }

  if (request.method === "resources/list") {
    respond(request.id, {
      resources: [...lastReports.keys()].map((scanId) => ({
        uri: `ide-security://scan/${scanId}`,
        name: `Scan ${scanId}`,
        mimeType: "application/json"
      }))
    });
    return;
  }

  if (request.method === "resources/read") {
    const scanId = request.params?.uri?.split("/").pop();
    const report = lastReports.get(scanId);
    respond(request.id, {
      contents: report ? [{ uri: request.params.uri, mimeType: "application/json", text: JSON.stringify(report, null, 2) }] : []
    });
    return;
  }

  respond(request.id, null);
}

function callTool(id, name, args) {
  try {
    if (name === "list_installed_ide_extensions") {
      return toolResult(id, discoverLocalInstallations());
    }
    if (name === "scan_extension") {
      const extension = scanExtension({ path: resolve(args.path), type: args.ecosystem ?? "vscode" });
      return toolResult(id, extension);
    }
    if (name === "get_extension_risk_report") {
      const report = scanTargets({ paths: args.paths?.map(resolve) ?? [], includeFixtures: Boolean(args.fixtures), allLocal: Boolean(args.allLocal) });
      lastReports.set(report.scan_id, report);
      return toolResult(id, report);
    }
    if (name === "compare_extension_versions") {
      const before = scanExtension({ path: resolve(args.beforePath), type: args.ecosystem ?? "vscode" });
      const after = scanExtension({ path: resolve(args.afterPath), type: args.ecosystem ?? "vscode" });
      return toolResult(id, {
        before: summarize(before),
        after: summarize(after),
        new_findings: (after?.findings ?? []).filter((finding) => !(before?.findings ?? []).some((old) => old.rule_id === finding.rule_id))
      });
    }
    if (name === "explain_finding") {
      return toolResult(id, explainFinding(args.finding));
    }
    if (name === "export_report") {
      const report = scanTargets({ paths: args.paths?.map(resolve) ?? [], includeFixtures: Boolean(args.fixtures), allLocal: Boolean(args.allLocal) });
      const outputPath = resolve(args.outputPath ?? `${report.scan_id}.json`);
      writeFileSync(outputPath, `${JSON.stringify(report, null, 2)}\n`);
      lastReports.set(report.scan_id, report);
      return toolResult(id, { outputPath, scan_id: report.scan_id });
    }
    respondError(id, -32601, `Unknown tool: ${name}`);
  } catch (error) {
    respondError(id, -32000, error.message);
  }
}

function tools() {
  return [
    { name: "list_installed_ide_extensions", description: "List installed VS Code-compatible and JetBrains extension/plugin paths.", inputSchema: { type: "object", properties: {} } },
    { name: "scan_extension", description: "Scan a single extension/plugin path.", inputSchema: { type: "object", required: ["path"], properties: { path: { type: "string" }, ecosystem: { enum: ["vscode", "jetbrains"] } } } },
    { name: "get_extension_risk_report", description: "Create a risk report for local paths, fixtures, or local IDE installations.", inputSchema: { type: "object", properties: { paths: { type: "array", items: { type: "string" } }, fixtures: { type: "boolean" }, allLocal: { type: "boolean" } } } },
    { name: "compare_extension_versions", description: "Compare findings between two extension directories.", inputSchema: { type: "object", required: ["beforePath", "afterPath"], properties: { beforePath: { type: "string" }, afterPath: { type: "string" }, ecosystem: { enum: ["vscode", "jetbrains"] } } } },
    { name: "explain_finding", description: "Explain a finding object and remediation.", inputSchema: { type: "object", required: ["finding"], properties: { finding: { type: "object" } } } },
    { name: "export_report", description: "Export a JSON report to disk.", inputSchema: { type: "object", properties: { paths: { type: "array", items: { type: "string" } }, fixtures: { type: "boolean" }, allLocal: { type: "boolean" }, outputPath: { type: "string" } } } }
  ];
}

function summarize(extension) {
  if (!extension) return null;
  return {
    extension_id: extension.extension_id,
    version: extension.version,
    severity: extension.severity,
    risk_score: extension.risk_score,
    finding_count: extension.findings.length
  };
}

function explainFinding(finding) {
  return {
    severity: finding?.severity,
    category: finding?.category,
    why_it_matters: finding?.evidence_summary,
    confidence: finding?.confidence,
    evidence_type: finding?.evidence_type,
    recommendation: finding?.recommendation,
    false_positive_control: "Escalation to HIGH/CRITICAL requires linked evidence, not a single risky API usage."
  };
}

function toolResult(id, value) {
  respond(id, { content: [{ type: "text", text: JSON.stringify(value, null, 2) }] });
}

function respond(id, result) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, result })}\n`);
}

function respondError(id, code, message) {
  process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } })}\n`);
}
