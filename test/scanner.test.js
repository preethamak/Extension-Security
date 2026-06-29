import assert from "node:assert/strict";
import test from "node:test";
import { join } from "node:path";
import { scanTargets, discoverFromPath } from "../lib/scanner.js";

test("fixture scan classifies benign and malicious VS Code extensions separately", () => {
  const report = scanTargets({ includeFixtures: true });
  assert.equal(report.summary.total_extensions, 3);

  const malicious = report.extensions.find((extension) => extension.extension_id === "unknown.shadow-helper");
  const benign = report.extensions.find((extension) => extension.extension_id === "trusted.trusted-formatter");

  assert.ok(malicious);
  assert.ok(benign);
  assert.equal(malicious.severity, "HIGH");
  assert.equal(malicious.verdict, "suspicious");
  assert.ok(malicious.risk_score >= 75);
  assert.notEqual(benign.severity, "HIGH");
  assert.notEqual(benign.verdict, "malicious");
  assert.equal(benign.verdict, "review");
  assert.ok(malicious.findings.some((finding) => finding.rule_id === "secret-access"));
  assert.ok(malicious.findings.some((finding) => finding.rule_id === "direct-credential-exfiltration"));
  assert.ok(malicious.findings.some((finding) => finding.rule_id === "network-access"));
  assert.ok(malicious.findings.some((finding) => finding.rule_id === "process-execution"));
});

test("discoverFromPath handles a directory containing extension directories", () => {
  const discovered = discoverFromPath(join(process.cwd(), "fixtures"));
  assert.ok(discovered.some((target) => target.path.endsWith("vscode-benign")));
  assert.ok(discovered.some((target) => target.path.endsWith("vscode-malicious")));
});

test("JetBrains plugin descriptor is scanned", () => {
  const report = scanTargets({ paths: [join(process.cwd(), "fixtures", "jetbrains-benign")] });
  assert.equal(report.extensions[0].ecosystem, "jetbrains");
  assert.equal(report.extensions[0].extension_id, "com.example.jetbrains-helper");
  assert.ok(report.extensions[0].findings.some((finding) => finding.rule_id === "jetbrains-runtime-hooks"));
});
