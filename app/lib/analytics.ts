import type { ExtensionReport, Finding, ScanReport, Severity, Verdict } from "../types";

export const severityOrder: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const verdictOrder: Verdict[] = ["malicious", "suspicious", "review", "clean"];

export function topCapabilities(report: ScanReport | null, limit = 8) {
  const counts = new Map<string, number>();
  for (const extension of report?.extensions ?? []) {
    for (const capability of extension.capabilities) {
      counts.set(capability.id, (counts.get(capability.id) ?? 0) + capability.count);
    }
  }
  return [...counts.entries()]
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value)
    .slice(0, limit);
}

export function findingCategories(report: ScanReport | null) {
  const counts = new Map<string, number>();
  for (const finding of allFindings(report)) {
    counts.set(finding.category, (counts.get(finding.category) ?? 0) + 1);
  }
  return [...counts.entries()].map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value);
}

export function severityDistribution(report: ScanReport | null) {
  return severityOrder.map((name) => ({ name, value: report?.summary.by_severity?.[name] ?? 0 }));
}

export function verdictDistribution(report: ScanReport | null) {
  return verdictOrder.map((name) => ({ name, value: report?.summary.by_verdict?.[name] ?? 0 }));
}

export function topRiskExtensions(report: ScanReport | null, limit = 6): ExtensionReport[] {
  return [...(report?.extensions ?? [])].sort((a, b) => b.risk_score - a.risk_score).slice(0, limit);
}

export function allFindings(report: ScanReport | null): Finding[] {
  return (report?.extensions ?? []).flatMap((extension) => extension.findings);
}

export function averageRisk(report: ScanReport | null) {
  const extensions = report?.extensions ?? [];
  if (!extensions.length) return 0;
  return Math.round(extensions.reduce((sum, extension) => sum + extension.risk_score, 0) / extensions.length);
}

export function policyReadiness(report: ScanReport | null) {
  const extensions = report?.extensions ?? [];
  if (!extensions.length) return 0;
  const reviewed = extensions.filter((extension) => extension.verdict === "clean" || extension.verdict === "review").length;
  return Math.round((reviewed / extensions.length) * 100);
}

export function quickFilters(report: ScanReport | null) {
  const extensions = report?.extensions ?? [];
  return [
    { label: "VS Code", value: extensions.filter((extension) => extension.ecosystem === "vscode").length },
    { label: "JetBrains", value: extensions.filter((extension) => extension.ecosystem === "jetbrains").length },
    { label: "Low risk", value: extensions.filter((extension) => extension.severity === "LOW" || extension.severity === "INFO").length },
    { label: "Medium risk", value: extensions.filter((extension) => extension.severity === "MEDIUM").length },
    { label: "High risk", value: extensions.filter((extension) => extension.severity === "HIGH" || extension.severity === "CRITICAL").length },
    { label: "Needs review", value: extensions.filter((extension) => extension.verdict === "review" || extension.verdict === "suspicious").length }
  ];
}

export function verifiedLikeVendors(report: ScanReport | null) {
  const trusted = new Set(["microsoft", "ms-vscode", "ms-python", "ms-toolsai", "github", "atlassian", "redhat", "golang", "rust-lang", "jetbrains"]);
  return (report?.extensions ?? []).filter((extension) => trusted.has(extension.publisher.toLowerCase())).length;
}

export function postureMetricCards(report: ScanReport | null) {
  return report?.posture_metrics ?? [];
}

export function postureStatusCounts(report: ScanReport | null) {
  const counts = { success: 0, warning: 0, failure: 0, skipped: 0 };
  for (const metric of report?.posture_metrics ?? []) {
    counts[metric.status] += 1;
  }
  return [
    { name: "pass", value: counts.success, fill: "#0f8b5f" },
    { name: "warn", value: counts.warning, fill: "#c77b00" },
    { name: "fail", value: counts.failure, fill: "#d92d20" },
    { name: "skip", value: counts.skipped, fill: "#6b7280" }
  ];
}

export function riskBandPercentages(report: ScanReport | null) {
  const total = Math.max(1, report?.summary.total_extensions ?? 0);
  const high = ((report?.summary.by_severity?.HIGH ?? 0) + (report?.summary.by_severity?.CRITICAL ?? 0));
  const medium = report?.summary.by_severity?.MEDIUM ?? 0;
  const low = total - high - medium;
  return {
    high: Math.round((high / total) * 100),
    medium: Math.round((medium / total) * 100),
    low: Math.max(0, Math.round((low / total) * 100))
  };
}

export function extensionSourceBreakdown(report: ScanReport | null) {
  const counts = new Map<string, number>();
  for (const extension of report?.extensions ?? []) {
    counts.set(extension.source || "unknown", (counts.get(extension.source || "unknown") ?? 0) + 1);
  }
  return [...counts.entries()].map(([name, value]) => ({ name, value }));
}

export function dimensionAverages(report: ScanReport | null) {
  const rows = new Map<string, { label: string; total: number; count: number; failures: number; warnings: number }>();
  for (const extension of report?.extensions ?? []) {
    for (const dimension of extension.risk_dimensions ?? []) {
      const current = rows.get(dimension.id) ?? { label: dimension.label, total: 0, count: 0, failures: 0, warnings: 0 };
      current.total += dimension.effective_score ?? dimension.score;
      current.count += 1;
      current.failures += dimension.status === "failure" ? 1 : 0;
      current.warnings += dimension.status === "warning" ? 1 : 0;
      rows.set(dimension.id, current);
    }
  }
  return [...rows.values()]
    .map((row) => ({
      name: row.label,
      score: row.count ? Math.round(row.total / row.count) : 0,
      failures: row.failures,
      warnings: row.warnings
    }))
    .sort((a, b) => b.score - a.score);
}

export function catalogSections(report: ScanReport | null) {
  const extensions = report?.extensions ?? [];
  return [
    {
      title: "High evidence queue",
      subtitle: "Correlated static chains and strongest scores",
      items: extensions
        .filter((extension) => extension.verdict === "suspicious" || extension.risk_score >= 65)
        .sort((a, b) => b.risk_score - a.risk_score)
        .slice(0, 6)
    },
    {
      title: "Sideloaded or private",
      subtitle: "Needs provenance, hash, and owner approval",
      items: extensions
        .filter((extension) => extension.source === "vsix" || extension.capabilities.some((capability) => capability.id === "private_extension"))
        .sort((a, b) => b.risk_score - a.risk_score)
        .slice(0, 6)
    },
    {
      title: "MCP / AI tooling",
      subtitle: "Extensions that expand agent tool access",
      items: extensions
        .filter((extension) => extension.capabilities.some((capability) => capability.id === "mcp_or_ai_tooling"))
        .sort((a, b) => b.risk_score - a.risk_score)
        .slice(0, 6)
    },
    {
      title: "Startup execution",
      subtitle: "Runs early or broadly inside the IDE",
      items: extensions
        .filter((extension) => extension.capabilities.some((capability) => capability.id === "startup_activation" || capability.id === "broad_activation"))
        .sort((a, b) => b.risk_score - a.risk_score)
        .slice(0, 6)
    }
  ];
}
