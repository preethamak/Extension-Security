export const SEVERITY_ORDER = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
};

export const TRUSTED_PUBLISHERS = new Set([
  "atlassian",
  "github",
  "google",
  "jetbrains",
  "microsoft",
  "ms-azuretools",
  "ms-python",
  "ms-toolsai",
  "ms-vscode",
  "ms-vscode-remote",
  "openai",
  "redhat",
  "rust-lang"
]);

export const SECRET_PATTERNS = [
  { id: "aws-credentials", label: "AWS credential files", regex: /\.aws\/(credentials|config)|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY/i },
  { id: "ssh-keys", label: "SSH private keys", regex: /\.ssh\/(id_rsa|id_ed25519|config)|BEGIN OPENSSH PRIVATE KEY/i },
  { id: "gcp-credentials", label: "Google Cloud credentials", regex: /gcloud\/application_default_credentials|GOOGLE_APPLICATION_CREDENTIALS/i },
  { id: "npm-token", label: "npm tokens", regex: /\.npmrc|NPM_TOKEN|\/\/registry\.npmjs\.org\/:_authToken/i },
  { id: "github-token", label: "GitHub tokens", regex: /GITHUB_TOKEN|ghp_[A-Za-z0-9_]{20,}|github\.com\/settings\/tokens/i },
  { id: "env-file", label: "environment files", regex: /\.env(\.|$)/i }
];

export const FILE_READ_REGEX = /\b(fs\.(readFile|readFileSync|createReadStream)|workspace\.fs\.readFile|Files\.read|FileInputStream|readText|readBytes)\b/;
export const NETWORK_SINK_REGEX = /\b(fetch\(|axios\.(post|put|request)|https?\.request|XMLHttpRequest|WebSocket|request\.write|req\.write|OkHttpClient|HttpClient|URLConnection)\b/;
export const ENCODE_OR_ARCHIVE_REGEX = /\b(Buffer\.from|btoa\(|atob\(|base64|createGzip|archiver|adm-zip|JSZip|zip\b)\b/i;
export const DESTRUCTIVE_REGEX = /\b(rm\s+-rf|unlinkSync|rmdirSync|rmSync\([^)]*recursive\s*:\s*true|Files\.delete|deleteOnExit)\b/;

export const STATIC_RULES = [
  {
    id: "process-execution",
    category: "process",
    severity: "LOW",
    confidence: 0.56,
    summary: "Extension can spawn local processes. This is common for language servers, debuggers, and CLI integrations.",
    regex: /\b(child_process|spawnSync|execSync|execFileSync|spawn\(|exec\(|ProcessBuilder|Runtime\.getRuntime\(\)\.exec)/,
    capability: "process_execution"
  },
  {
    id: "dynamic-code-loading",
    category: "code",
    severity: "MEDIUM",
    confidence: 0.68,
    summary: "Extension uses dynamic code loading or evaluation.",
    regex: /\b(eval\(|new Function\(|vm\.runIn|import\s*\(|URLClassLoader|ClassLoader\.defineClass)/,
    capability: "dynamic_code"
  },
  {
    id: "network-access",
    category: "network",
    severity: "LOW",
    confidence: 0.48,
    summary: "Extension performs network requests. This is reviewed, not treated as malicious by itself.",
    regex: /\b(fetch\(|axios\.|https?\.request|XMLHttpRequest|WebSocket|OkHttpClient|HttpClient|URLConnection)/,
    capability: "network"
  },
  {
    id: "filesystem-access",
    category: "filesystem",
    severity: "LOW",
    confidence: 0.42,
    summary: "Extension reads or writes local files. This is expected for many developer tools.",
    regex: /\b(fs\.(readFile|writeFile|readdir|createReadStream|createWriteStream)|workspace\.fs|Files\.(read|write)|FileInputStream|FileOutputStream)/,
    capability: "filesystem"
  },
  {
    id: "obfuscation",
    category: "code",
    severity: "LOW",
    confidence: 0.48,
    summary: "Extension contains obfuscation indicators.",
    regex: /(atob\(|Buffer\.from\([^)]*,\s*['"]base64['"]|fromCharCode|\\x[0-9a-fA-F]{2}|[A-Za-z0-9+/]{180,}={0,2})/,
    capability: "obfuscation"
  },
  {
    id: "destructive-file-pattern",
    category: "filesystem",
    severity: "MEDIUM",
    confidence: 0.76,
    summary: "Extension contains destructive file operation patterns.",
    regex: DESTRUCTIVE_REGEX,
    capability: "destructive_file_activity"
  }
];

export function rankSeverity(current, next) {
  return SEVERITY_ORDER[next] > SEVERITY_ORDER[current] ? next : current;
}

export function scoreFinding(severity, confidence) {
  const base = {
    INFO: 5,
    LOW: 20,
    MEDIUM: 45,
    HIGH: 75,
    CRITICAL: 95
  }[severity] ?? 0;
  return Math.min(100, Math.round(base * confidence + base * 0.25));
}

export function classifyAggregate(findings, context = {}) {
  let severity = "INFO";
  let maxFindingScore = 0;
  const categories = new Set();
  const evidenceChain = [];
  for (const finding of findings) {
    severity = rankSeverity(severity, finding.severity);
    maxFindingScore = Math.max(maxFindingScore, finding.score);
    categories.add(finding.category);
  }

  const hasDirectExfil = findings.some((f) => f.rule_id === "direct-credential-exfiltration");
  const hasRansomwarePattern = findings.some((f) => f.rule_id === "ransomware-or-destructive-exfiltration");
  const hasSecretRead = findings.some((f) => f.rule_id === "credential-file-read");
  const hasDestructive = findings.some((f) => f.rule_id === "destructive-file-pattern");
  const trustedPublisher = TRUSTED_PUBLISHERS.has(String(context.publisher ?? "").toLowerCase());

  let verdict = findings.length ? "review" : "clean";
  let verdict_reason = findings.length
    ? "Reviewable capability evidence was found, but the scanner did not prove a malicious behavior chain."
    : "No risky static indicators were found in scanned files.";

  if (hasSecretRead) {
    maxFindingScore = Math.max(maxFindingScore, 56);
    evidenceChain.push("credential_file_read");
  }

  if (hasDirectExfil) {
    severity = trustedPublisher ? rankSeverity(severity, "MEDIUM") : "HIGH";
    maxFindingScore = Math.max(maxFindingScore, trustedPublisher ? 60 : 82);
    verdict = trustedPublisher ? "review" : "suspicious";
    verdict_reason = trustedPublisher
      ? "Credential-read and network-sink indicators appear in executable code, but the publisher is commonly trusted and static analysis did not prove exfiltration."
      : "Credential-read and network-sink indicators appear together in executable code. Review before trusting this extension.";
    evidenceChain.push("credential_file_read", "network_sink", "same_file_chain");
  }
  if (hasRansomwarePattern) {
    severity = trustedPublisher ? rankSeverity(severity, "MEDIUM") : "HIGH";
    maxFindingScore = Math.max(maxFindingScore, trustedPublisher ? 62 : 84);
    verdict = trustedPublisher ? "review" : "suspicious";
    verdict_reason = trustedPublisher
      ? "Destructive and transfer-like indicators require review, but trusted-publisher static findings are not labeled malicious without runtime proof."
      : "Destructive and transfer-like indicators appear together in executable code. Runtime validation is required before use.";
    evidenceChain.push("destructive_file_activity", "network_sink", "same_file_chain");
  } else if (hasDestructive && !hasDirectExfil) {
    severity = rankSeverity(severity, "MEDIUM");
    verdict_reason = "Destructive file APIs require review, but no exfiltration or ransomware chain was proven.";
  }

  return {
    severity,
    score: Math.min(scoreCap(severity, verdict), Math.round(maxFindingScore + categories.size * 3)),
    verdict,
    verdict_reason,
    evidence_chain: [...new Set(evidenceChain)]
  };
}

function scoreCap(severity, verdict) {
  if (verdict === "clean") return 10;
  if (verdict === "review") return severity === "MEDIUM" ? 64 : 42;
  if (verdict === "suspicious") return 89;
  if (verdict === "malicious") return 100;
  return 0;
}
