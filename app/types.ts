export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type Verdict = "clean" | "review" | "suspicious" | "malicious";

export type Finding = {
  finding_id: string;
  severity: Severity;
  category: string;
  confidence: number;
  evidence_type: string;
  evidence_summary: string;
  rule_id: string;
  file_refs: string[];
  recommendation: string;
};

export type RiskDimension = {
  id: string;
  label: string;
  weight: number;
  score: number;
  effective_score: number;
  status: "success" | "warning" | "failure";
  signals: string[];
  explanation: string;
  remediation: string;
};

export type ExtensionReport = {
  instance_id: string;
  extension_id: string;
  name: string;
  description: string;
  publisher: string;
  version: string;
  categories: string[];
  repository: string;
  source: string;
  installed_timestamp: number | null;
  is_builtin: boolean;
  is_application_scoped: boolean;
  is_pinned: boolean;
  ecosystem: "vscode" | "jetbrains";
  install_path: string;
  artifact_hash: string;
  severity: Severity;
  verdict: Verdict;
  verdict_reason: string;
  evidence_chain: string[];
  risk_score: number;
  risk_dimensions: RiskDimension[];
  remediation: string[];
  capabilities: Array<{ id: string; count: number }>;
  findings: Finding[];
  scanned_files: number;
  sampled_files: string[];
};

export type PostureMetric = {
  id: string;
  label: string;
  status: "success" | "warning" | "failure" | "skipped";
  score: number | null;
  count: number;
  reason: string;
  extension_ids: string[];
};

export type ScanReport = {
  schema_version: string;
  scan_id: string;
  created_at: string;
  privacy_mode: string;
  summary: {
    total_extensions: number;
    by_severity: Partial<Record<Severity, number>>;
    by_verdict: Partial<Record<Verdict, number>>;
    max_score: number;
    posture_failures: number;
    posture_warnings: number;
  };
  posture_metrics: PostureMetric[];
  extensions: ExtensionReport[];
};

export type InventoryTarget = {
  type: "vscode" | "jetbrains";
  path: string;
};
