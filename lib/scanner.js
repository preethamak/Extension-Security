import { createHash } from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, readSync, readdirSync, statSync } from "node:fs";
import { homedir, platform } from "node:os";
import { basename, join, relative } from "node:path";
import {
  classifyAggregate,
  DESTRUCTIVE_REGEX,
  ENCODE_OR_ARCHIVE_REGEX,
  FILE_READ_REGEX,
  NETWORK_SINK_REGEX,
  scoreFinding,
  SECRET_PATTERNS,
  STATIC_RULES
} from "./rules.js";

const TEXT_EXTENSIONS = new Set([".js", ".cjs", ".mjs", ".ts", ".tsx", ".json", ".xml", ".kt", ".java", ".py", ".sh", ".ps1", ".yml", ".yaml"]);
const EXECUTABLE_TEXT_EXTENSIONS = new Set([".js", ".cjs", ".mjs", ".ts", ".tsx", ".kt", ".java", ".py", ".sh", ".ps1"]);
const BINARY_RISK_EXTENSIONS = /\.(node|dll|dylib|so|exe|bin|jar)$/i;
const SKIP_DIRS = new Set([".git", ".next", "node_modules", "dist/browser", "build", "out/test", "coverage", "test", "tests", "__tests__", "docs", "examples", ".cache"]);

export function scanTargets({ paths = [], includeFixtures = false, allLocal = false, latestOnly = false } = {}) {
  const targets = [];
  if (includeFixtures) {
    targets.push(
      { type: "vscode", path: join(process.cwd(), "fixtures", "vscode-benign") },
      { type: "vscode", path: join(process.cwd(), "fixtures", "vscode-malicious") },
      { type: "jetbrains", path: join(process.cwd(), "fixtures", "jetbrains-benign") }
    );
  }

  for (const inputPath of paths) {
    targets.push(...discoverFromPath(inputPath));
  }

  if (allLocal) {
    targets.push(...discoverLocalInstallations());
  }

  const vscodeInventory = loadVsCodeInventory();
  const settingsPosture = loadSettingsPosture();
  const uniqueTargets = latestOnly ? latestTargets(targets) : targets;
  const extensions = uniqueTargets
    .filter((target, index, arr) => arr.findIndex((item) => item.path === target.path) === index)
    .map((target) => scanExtension({ ...target, inventory: vscodeInventory.byPath.get(target.path) ?? vscodeInventory.byId.get(pathIdHint(target.path)) }))
    .filter(Boolean);

  return buildReport(extensions, buildPostureMetrics(extensions, settingsPosture));
}

export function discoverLocalInstallations() {
  const home = homedir();
  const candidates = [
    join(home, ".vscode", "extensions"),
    join(home, ".vscode-insiders", "extensions"),
    join(home, ".vscodium", "extensions"),
    join(home, ".cursor", "extensions"),
    join(home, ".windsurf", "extensions")
  ];

  if (platform() === "darwin") {
    candidates.push(
      join(home, "Library", "Application Support", "JetBrains"),
      join(home, "Library", "Application Support", "Code", "User", "globalStorage")
    );
  }
  if (platform() === "win32") {
    const appData = process.env.APPDATA;
    const localAppData = process.env.LOCALAPPDATA;
    if (appData) {
      candidates.push(join(appData, "Code", "User", "globalStorage"));
      candidates.push(join(appData, "JetBrains"));
    }
    if (localAppData) {
      candidates.push(join(localAppData, "Programs", "Microsoft VS Code", "resources", "app", "extensions"));
    }
  }

  return candidates.flatMap(discoverFromPath);
}

export function discoverFromPath(inputPath) {
  if (!existsSync(inputPath)) return [];
  const stats = statSync(inputPath);
  if (stats.isFile()) return [];

  if (existsSync(join(inputPath, "package.json"))) {
    return [{ type: "vscode", path: inputPath }];
  }
  if (existsSync(join(inputPath, "META-INF", "plugin.xml"))) {
    return [{ type: "jetbrains", path: inputPath }];
  }

  const entries = safeReaddir(inputPath);
  return entries.flatMap((entry) => {
    const child = join(inputPath, entry);
    if (entry.startsWith(".")) return [];
    if (!safeStat(child)?.isDirectory()) return [];
    if (existsSync(join(child, "package.json"))) return [{ type: "vscode", path: child }];
    if (existsSync(join(child, "META-INF", "plugin.xml"))) return [{ type: "jetbrains", path: child }];
    if (/^20\d\d\./.test(entry) || /^[A-Za-z]+20\d\d/.test(entry)) {
      return discoverFromPath(join(child, "plugins"));
    }
    return [];
  });
}

function latestTargets(targets) {
  const byId = new Map();
  for (const target of targets) {
    const descriptor = target.type === "jetbrains" ? readJetBrainsDescriptor(target.path) : readVsCodeDescriptor(target.path);
    if (!descriptor) continue;
    const key = `${target.type}:${descriptor.id}`;
    const current = byId.get(key);
    if (!current || compareVersions(descriptor.version, current.version) >= 0) {
      byId.set(key, { ...target, version: descriptor.version });
    }
  }
  return [...byId.values()].map(({ version, ...target }) => target);
}

function compareVersions(left, right) {
  const a = String(left).split(/[^0-9]+/).filter(Boolean).map(Number);
  const b = String(right).split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    const diff = (a[index] ?? 0) - (b[index] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function loadVsCodeInventory() {
  const byPath = new Map();
  const byId = new Map();
  const home = homedir();
  const inventoryFiles = [
    join(home, ".vscode", "extensions", "extensions.json"),
    join(home, ".vscode-insiders", "extensions", "extensions.json"),
    join(home, ".vscodium", "extensions", "extensions.json"),
    join(home, ".cursor", "extensions", "extensions.json"),
    join(home, ".windsurf", "extensions", "extensions.json")
  ];

  for (const file of inventoryFiles) {
    if (!existsSync(file)) continue;
    try {
      const entries = JSON.parse(readFileSync(file, "utf8"));
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        const id = entry?.identifier?.id?.toLowerCase();
        const path = entry?.location?.fsPath ?? entry?.location?.path;
        if (path) byPath.set(path, entry);
        if (id) {
          const current = byId.get(id);
          if (!current || compareVersions(entry.version, current.version) >= 0) byId.set(id, entry);
        }
      }
    } catch {
      continue;
    }
  }
  return { byPath, byId };
}

function loadSettingsPosture() {
  const home = homedir();
  const settingsFiles = [
    join(home, ".config", "Code", "User", "settings.json"),
    join(home, ".config", "Cursor", "User", "settings.json"),
    join(home, ".config", "Windsurf", "User", "settings.json")
  ];
  for (const file of settingsFiles) {
    if (!existsSync(file)) continue;
    try {
      const settings = JSON.parse(stripJsonComments(readFileSync(file, "utf8")));
      const overrides = settings["extensions.supportUntrustedWorkspaces"] ?? {};
      const trust_overrides = [];
      if (overrides && typeof overrides === "object") {
        for (const [extId, value] of Object.entries(overrides)) {
          if (value === true || (value && typeof value === "object" && (value.supported === true || value.supported === "limited"))) {
            trust_overrides.push(extId);
          }
        }
      }
      return {
        settings_found: true,
        trust_overrides,
        workspace_trust_enabled: settings["security.workspace.trust.enabled"],
        task_auto: settings["task.allowAutomaticTasks"],
        global_auto_approve: settings["chat.tools.global.autoApprove"],
        terminal_auto_approve: settings["chat.tools.terminal.autoApprove"],
        terminal_ignore_defaults: settings["chat.tools.terminal.ignoreDefaultAutoApproveRules"],
        url_auto_approve: settings["chat.tools.urls.autoApprove"]
      };
    } catch {
      return { settings_found: true, trust_overrides: [] };
    }
  }
  return { settings_found: false, trust_overrides: [] };
}

function stripJsonComments(text) {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

function pathIdHint(path) {
  const name = basename(path).replace(/-\d+\.\d+.*$/, "");
  return name.toLowerCase();
}

function isTrustedPublisher(publisher) {
  return [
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
  ].includes(String(publisher ?? "").toLowerCase());
}

export function scanExtension(target) {
  const descriptor = target.type === "jetbrains" ? readJetBrainsDescriptor(target.path) : readVsCodeDescriptor(target.path);
  if (!descriptor) return null;

  const files = walkFiles(target.path, 90);
  const artifactHash = hashFiles(target.path, files);
  const findings = [];
  const capabilities = new Map();
  const fileRefs = [];

  addManifestFindings({ target, descriptor, findings, capabilities });
  addInventoryFindings({ target, descriptor, findings, capabilities });

  for (const file of files) {
    const rel = relative(target.path, file);
    if (isBundledOrMinified(rel)) continue;
    if (BINARY_RISK_EXTENSIONS.test(file)) {
      pushFinding(findings, {
        extension: descriptor,
        rule_id: "native-or-packed-artifact",
        category: "code",
        severity: "MEDIUM",
        confidence: 0.66,
        evidence_type: "artifact",
        evidence_summary: `Packed or native artifact present: ${rel}`,
        file_refs: [rel]
      });
      incrementCapability(capabilities, "native_or_packed_artifact");
      continue;
    }

    if (!isTextFile(file) || !isExecutableTextFile(file)) continue;
    const text = safeRead(file, 180_000);
    if (!text) continue;
    addCorrelatedFindings({ descriptor, findings, capabilities, rel, text });
    for (const rule of STATIC_RULES) {
      if (rule.regex.test(text)) {
        pushFinding(findings, {
          extension: descriptor,
          rule_id: rule.id,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          evidence_type: "static",
          evidence_summary: rule.summary,
          file_refs: [rel]
        });
        incrementCapability(capabilities, rule.capability);
      }
    }
    for (const secret of SECRET_PATTERNS) {
      if (secret.regex.test(text)) {
        pushFinding(findings, {
          extension: descriptor,
          rule_id: "secret-access",
          category: "secrets",
          severity: "LOW",
          confidence: 0.52,
          evidence_type: "static",
          evidence_summary: `References ${secret.label}. This is review-only unless paired with file reads and network sinks in the same executable code path.`,
          file_refs: [rel]
        });
        incrementCapability(capabilities, "secret_access");
      }
    }
    fileRefs.push(rel);
  }

  const aggregate = classifyAggregate(findings, { publisher: descriptor.publisher });
  const dimensions = buildRiskDimensions({ target, descriptor, findings, capabilities });
  const instanceId = createHash("sha256")
    .update(`${descriptor.id}:${descriptor.version}:${target.path}:${artifactHash}`)
    .digest("hex")
    .slice(0, 16);
  return {
    instance_id: instanceId,
    extension_id: descriptor.id,
    name: descriptor.name,
    description: descriptor.description,
    publisher: descriptor.publisher,
    version: descriptor.version,
    categories: descriptor.categories,
    repository: descriptor.repository,
    source: target.inventory?.metadata?.source ?? "unknown",
    installed_timestamp: target.inventory?.metadata?.installedTimestamp ?? null,
    is_builtin: Boolean(target.inventory?.metadata?.isBuiltin),
    is_application_scoped: Boolean(target.inventory?.metadata?.isApplicationScoped),
    is_pinned: Boolean(target.inventory?.metadata?.pinned),
    ecosystem: target.type,
    install_path: target.path,
    artifact_hash: artifactHash,
    severity: aggregate.severity,
    verdict: aggregate.verdict,
    verdict_reason: aggregate.verdict_reason,
    evidence_chain: aggregate.evidence_chain,
    risk_score: aggregate.score,
    risk_dimensions: dimensions,
    remediation: buildExtensionRemediation({ descriptor, findings, dimensions }),
    capabilities: [...capabilities.entries()].map(([id, count]) => ({ id, count })),
    findings,
    scanned_files: files.length,
    sampled_files: fileRefs.slice(0, 30)
  };
}

function buildRiskDimensions({ target, descriptor, findings, capabilities }) {
  const caps = new Map(capabilities);
  const metadata = target.inventory?.metadata ?? {};
  const source = metadata.source ?? "unknown";
  const trustedPublisher = isTrustedPublisher(descriptor.publisher);
  const hasRepo = Boolean(descriptor.repository);
  const hasVsix = source === "vsix";
  const hasPrivate = metadata.private === true;
  const hasPreRelease = metadata.isPreReleaseVersion === true || metadata.preRelease === true;
  const hasInstallScript = caps.has("install_script");
  const hasNative = caps.has("native_or_packed_artifact");
  const hasProcess = caps.has("process_execution");
  const hasDynamic = caps.has("dynamic_code");
  const hasPowerful = caps.has("powerful_contribution") || caps.has("jetbrains_runtime_hooks");
  const hasStartup = caps.has("startup_activation") || caps.has("broad_activation");
  const hasMcp = caps.has("mcp_or_ai_tooling");
  const hasNetwork = caps.has("network");
  const hasSecretAccess = caps.has("secret_access") || caps.has("credential_file_read");
  const hasDirectExfil = findings.some((finding) => finding.rule_id === "direct-credential-exfiltration");
  const hasDestructiveChain = findings.some((finding) => finding.rule_id === "ransomware-or-destructive-exfiltration");
  const hasDestructive = caps.has("destructive_file_activity");

  return [
    dimension({
      id: "source-integrity",
      label: "Source integrity",
      weight: 2,
      score: Math.max(
        hasRepo ? 0 : trustedPublisher ? 18 : 38,
        hasVsix ? 66 : 0,
        hasPrivate ? 34 : 0,
        hasPreRelease ? 28 : 0
      ),
      signals: [
        hasRepo ? "Repository metadata present" : "No repository metadata in manifest",
        trustedPublisher ? "Publisher in local trusted allowlist" : "Publisher not in local trusted allowlist",
        hasVsix ? "Installed from VSIX" : `Install source: ${source}`,
        hasPrivate ? "Private extension metadata" : "",
        hasPreRelease ? "Pre-release build installed" : ""
      ],
      explanation: "Ranks provenance and transparency. Sideloaded or closed community extensions need stronger review, but this dimension alone cannot mark an extension malicious.",
      remediation: hasVsix
        ? "Prefer Marketplace/OpenVSX or a signed internal registry. Keep the VSIX hash and publisher approval attached to the record."
        : hasRepo
          ? "Keep repository and publisher verification current."
          : "Add repository metadata or verify the publisher through an internal allowlist."
    }),
    dimension({
      id: "execution-surface",
      label: "Execution surface",
      weight: 2,
      score: Math.max(
        hasStartup ? 35 : 0,
        hasProcess ? 42 : 0,
        hasDynamic ? 58 : 0,
        hasNative ? 55 : 0,
        hasPowerful ? 34 : 0,
        hasInstallScript ? 62 : 0
      ),
      signals: [
        hasStartup ? "Activates broadly or on IDE startup" : "No broad startup activation detected",
        hasProcess ? "Can spawn local processes" : "",
        hasDynamic ? "Uses dynamic code loading" : "",
        hasNative ? "Contains native or packed artifacts" : "",
        hasPowerful ? "Registers tasks, debuggers, terminal hooks, or IDE actions" : "",
        hasInstallScript ? "Package install lifecycle script present" : ""
      ],
      explanation: "Measures ambient execution power. Language servers and debuggers commonly score here, so the dashboard treats this as exposure, not proof of abuse.",
      remediation: "Limit use in untrusted workspaces. Require owner approval for install scripts, broad activation, native binaries, and process execution."
    }),
    dimension({
      id: "data-exposure",
      label: "Data exposure",
      weight: 3,
      score: Math.max(
        hasNetwork ? 24 : 0,
        hasSecretAccess ? 50 : 0,
        hasDirectExfil ? 84 : 0,
        hasDestructiveChain ? 86 : 0
      ),
      signals: [
        hasNetwork ? "Network egress APIs detected" : "No network sink detected in sampled executable files",
        hasSecretAccess ? "Credential-like file references or reads detected" : "",
        hasDirectExfil ? "Credential read and network sink correlated in one file" : "",
        hasDestructiveChain ? "Destructive operation and transfer/archive indicators correlated" : ""
      ],
      explanation: "Focuses on what sensitive data could leave the machine. High scores require correlated executable evidence, not standalone strings.",
      remediation: hasDirectExfil || hasDestructiveChain
        ? "Disable until reviewed in a sandbox with file/network telemetry."
        : "Review destinations and credential access before allowing in sensitive repositories."
    }),
    dimension({
      id: "agentic-surface",
      label: "Agentic surface",
      weight: 2,
      score: hasMcp ? 55 : 0,
      signals: [
        hasMcp ? "Contributes MCP server definitions or language model tools" : "No MCP or language-model tool contribution detected"
      ],
      explanation: "Tracks extensions that expand AI-agent tool access. These need policy gating even when their code is benign.",
      remediation: hasMcp
        ? "Require explicit tool allow/ask policy before enabling this extension for AI-assisted workflows."
        : "No MCP or language-model tool policy action required for this extension."
    }),
    dimension({
      id: "supply-chain",
      label: "Supply chain",
      weight: 2,
      score: Math.max(hasInstallScript ? 62 : 0, hasNative ? 52 : 0, hasVsix ? 58 : 0, hasPrivate ? 32 : 0),
      signals: [
        hasInstallScript ? "Install lifecycle script can run during package setup" : "",
        hasNative ? "Opaque native/JAR/binary artifact present" : "",
        hasVsix ? "Bypassed marketplace install flow" : "",
        hasPrivate ? "Private distribution metadata" : "",
        !hasInstallScript && !hasNative && !hasVsix && !hasPrivate ? "No elevated supply-chain indicator found" : ""
      ],
      explanation: "Separates distribution and artifact risk from runtime behavior. Opaque artifacts need provenance, signing, or reproducible build evidence.",
      remediation: "Pin approved versions, keep artifact hashes, and route sideloaded/private extensions through review."
    }),
    dimension({
      id: "maintenance",
      label: "Maintenance posture",
      weight: 1,
      score: metadata.pinned ? 22 : 0,
      signals: [
        metadata.pinned ? "Extension is pinned" : "Extension is not pinned in local inventory",
        descriptor.categories.length ? `Categories: ${descriptor.categories.slice(0, 3).join(", ")}` : "No marketplace categories in manifest"
      ],
      explanation: "Lightweight operational context. Low-weight signals are capped so they cannot dominate the final risk picture.",
      remediation: metadata.pinned
        ? "Review pinned versions periodically so security fixes are not missed."
        : "No maintenance action from local metadata."
    })
  ];
}

function dimension({ id, label, weight, score, signals, explanation, remediation }) {
  const normalizedScore = Math.max(0, Math.min(100, Math.round(score)));
  const cappedScore = weight <= 1 ? Math.min(normalizedScore, 33) : weight <= 2 ? Math.min(normalizedScore, 66) : normalizedScore;
  return {
    id,
    label,
    weight,
    score: normalizedScore,
    effective_score: cappedScore,
    status: statusFromScore(cappedScore),
    signals: signals.filter(Boolean),
    explanation,
    remediation
  };
}

function statusFromScore(score) {
  if (score >= 67) return "failure";
  if (score >= 34) return "warning";
  return "success";
}

function buildExtensionRemediation({ descriptor, findings, dimensions }) {
  const actions = [];
  if (dimensions.some((item) => item.id === "source-integrity" && item.status !== "success")) {
    actions.push("Verify publisher, install source, repository metadata, and artifact hash before approving this extension.");
  }
  if (findings.some((finding) => finding.rule_id === "direct-credential-exfiltration" || finding.rule_id === "ransomware-or-destructive-exfiltration")) {
    actions.push("Disable and run dynamic sandbox validation with file, process, and network telemetry before re-enabling.");
  }
  if (findings.some((finding) => finding.rule_id === "mcp-or-ai-tool-contribution")) {
    actions.push("Attach MCP/tool allow-ask policy before allowing AI agents to call tools from this extension.");
  }
  if (findings.some((finding) => finding.rule_id === "install-script" || finding.rule_id === "native-or-packed-artifact")) {
    actions.push("Require owner approval for lifecycle scripts or opaque native artifacts.");
  }
  if (!actions.length) {
    actions.push(`No immediate remediation. Keep ${descriptor.id} in normal review cadence.`);
  }
  return actions;
}

function addCorrelatedFindings({ descriptor, findings, capabilities, rel, text }) {
  const referencesSecrets = SECRET_PATTERNS.some((secret) => secret.regex.test(text));
  const readsFiles = FILE_READ_REGEX.test(text);
  const sendsNetwork = NETWORK_SINK_REGEX.test(text);
  const encodesOrArchives = ENCODE_OR_ARCHIVE_REGEX.test(text);
  const destructive = DESTRUCTIVE_REGEX.test(text);

  if (referencesSecrets && readsFiles) {
    pushFinding(findings, {
      extension: descriptor,
      rule_id: "credential-file-read",
      category: "secrets",
      severity: "MEDIUM",
      confidence: 0.72,
      evidence_type: "correlated-static",
      evidence_summary: "Executable code references credential locations and file-read APIs in the same file.",
      file_refs: [rel]
    });
    incrementCapability(capabilities, "credential_file_read");
  }

  if (referencesSecrets && readsFiles && sendsNetwork) {
    pushFinding(findings, {
      extension: descriptor,
      rule_id: "direct-credential-exfiltration",
      category: "exfiltration",
      severity: "HIGH",
      confidence: 0.82,
      evidence_type: "correlated-static",
      evidence_summary: "Executable code combines credential file access with a network sink in the same file.",
      file_refs: [rel]
    });
    incrementCapability(capabilities, "credential_exfiltration_chain");
  }

  if (destructive && sendsNetwork && encodesOrArchives) {
    pushFinding(findings, {
      extension: descriptor,
      rule_id: "ransomware-or-destructive-exfiltration",
      category: "destructive",
      severity: "HIGH",
      confidence: 0.86,
      evidence_type: "correlated-static",
      evidence_summary: "Executable code combines destructive file operations, encoding/archive behavior, and network transfer indicators.",
      file_refs: [rel]
    });
    incrementCapability(capabilities, "destructive_exfiltration_chain");
  }
}

function readVsCodeDescriptor(root) {
  const manifestPath = join(root, "package.json");
  if (!existsSync(manifestPath)) return null;
  const pkg = JSON.parse(readFileSync(manifestPath, "utf8"));
  return {
    id: `${pkg.publisher ?? "unknown"}.${pkg.name ?? basename(root)}`,
    name: pkg.displayName ?? pkg.name ?? basename(root),
    description: pkg.description ?? "",
    publisher: pkg.publisher ?? "unknown",
    version: pkg.version ?? "0.0.0",
    categories: Array.isArray(pkg.categories) ? pkg.categories : [],
    repository: normalizeRepository(pkg.repository),
    raw: pkg
  };
}

function readJetBrainsDescriptor(root) {
  const descriptorPath = join(root, "META-INF", "plugin.xml");
  if (!existsSync(descriptorPath)) return null;
  const xml = readFileSync(descriptorPath, "utf8");
  const id = matchXml(xml, "id") ?? basename(root);
  return {
    id,
    name: matchXml(xml, "name") ?? id,
    description: stripXml(matchXml(xml, "description") ?? ""),
    publisher: matchXml(xml, "vendor") ?? "unknown",
    version: matchXml(xml, "version") ?? "0.0.0",
    categories: [],
    repository: "",
    raw: { xml }
  };
}

function normalizeRepository(repository) {
  if (!repository) return "";
  if (typeof repository === "string") return repository;
  if (typeof repository === "object") return repository.url ?? "";
  return "";
}

function stripXml(value) {
  return String(value).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

function addManifestFindings({ target, descriptor, findings, capabilities }) {
  if (target.type === "vscode") {
    const pkg = descriptor.raw;
    const activationEvents = pkg.activationEvents ?? [];
    const contributes = pkg.contributes ?? {};
    const scripts = pkg.scripts ?? {};
    if (activationEvents.includes("*")) {
      pushFinding(findings, {
        extension: descriptor,
        rule_id: "broad-activation",
        category: "capability",
        severity: "LOW",
        confidence: 0.62,
        evidence_type: "manifest",
        evidence_summary: "Extension activates for every workspace.",
        file_refs: ["package.json"]
      });
      incrementCapability(capabilities, "broad_activation");
    }
    if (activationEvents.includes("onStartupFinished")) {
      pushFinding(findings, {
        extension: descriptor,
        rule_id: "startup-activation",
        category: "posture",
        severity: "LOW",
        confidence: 0.68,
        evidence_type: "manifest",
        evidence_summary: "Extension activates during IDE startup. This increases ambient execution surface.",
        file_refs: ["package.json"]
      });
      incrementCapability(capabilities, "startup_activation");
    }
    if (contributes.debuggers || contributes.taskDefinitions || contributes.terminal) {
      pushFinding(findings, {
        extension: descriptor,
        rule_id: "powerful-vscode-contribution",
        category: "capability",
        severity: "LOW",
        confidence: 0.6,
        evidence_type: "manifest",
        evidence_summary: "Extension contributes debuggers, tasks, or terminal integrations.",
        file_refs: ["package.json"]
      });
      incrementCapability(capabilities, "powerful_contribution");
    }
    if (contributes.mcpServerDefinitionProviders || contributes.languageModelTools) {
      pushFinding(findings, {
        extension: descriptor,
        rule_id: "mcp-or-ai-tool-contribution",
        category: "agentic_ai",
        severity: "MEDIUM",
        confidence: 0.78,
        evidence_type: "manifest",
        evidence_summary: "Extension contributes MCP server definitions or language model tools, expanding AI-agent execution surface.",
        file_refs: ["package.json"]
      });
      incrementCapability(capabilities, "mcp_or_ai_tooling");
    }
    if (scripts.postinstall || scripts.preinstall || scripts.install) {
      pushFinding(findings, {
        extension: descriptor,
        rule_id: "install-script",
        category: "supply_chain",
        severity: "MEDIUM",
        confidence: 0.74,
        evidence_type: "manifest",
        evidence_summary: "Extension package declares install lifecycle scripts.",
        file_refs: ["package.json"]
      });
      incrementCapability(capabilities, "install_script");
    }
  } else {
    const xml = descriptor.raw.xml;
    if (/<applicationListeners|<projectListeners|<actions|<extensions/.test(xml)) {
      pushFinding(findings, {
        extension: descriptor,
        rule_id: "jetbrains-runtime-hooks",
        category: "capability",
        severity: "LOW",
        confidence: 0.58,
        evidence_type: "manifest",
        evidence_summary: "Plugin registers JetBrains actions, listeners, or extension points.",
        file_refs: ["META-INF/plugin.xml"]
      });
      incrementCapability(capabilities, "jetbrains_runtime_hooks");
    }
  }
}

function addInventoryFindings({ target, descriptor, findings, capabilities }) {
  const metadata = target.inventory?.metadata ?? {};
  if (metadata.source === "vsix") {
    pushFinding(findings, {
      extension: descriptor,
      rule_id: "sideloaded-vsix",
      category: "supply_chain",
      severity: "MEDIUM",
      confidence: 0.86,
      evidence_type: "inventory",
      evidence_summary: "Extension was installed from a VSIX file, bypassing normal marketplace install flow.",
      file_refs: ["extensions.json"]
    });
    incrementCapability(capabilities, "sideloaded_vsix");
  }
  if (metadata.private === true) {
    pushFinding(findings, {
      extension: descriptor,
      rule_id: "private-extension",
      category: "supply_chain",
      severity: "LOW",
      confidence: 0.62,
      evidence_type: "inventory",
      evidence_summary: "Extension metadata marks it as private. Verify it is distributed through a controlled internal process.",
      file_refs: ["extensions.json"]
    });
    incrementCapability(capabilities, "private_extension");
  }
  if (metadata.isPreReleaseVersion === true || metadata.preRelease === true) {
    pushFinding(findings, {
      extension: descriptor,
      rule_id: "pre-release-extension",
      category: "supply_chain",
      severity: "LOW",
      confidence: 0.58,
      evidence_type: "inventory",
      evidence_summary: "Pre-release extension version is installed.",
      file_refs: ["extensions.json"]
    });
    incrementCapability(capabilities, "pre_release");
  }
}

function pushFinding(findings, input) {
  const key = `${input.rule_id}:${input.file_refs?.[0] ?? ""}`;
  if (findings.some((finding) => finding.key === key)) return;
  findings.push({
    key,
    finding_id: `${input.extension.id}:${key}`.replaceAll(/\s+/g, "-"),
    extension_id: input.extension.id,
    version: input.extension.version,
    severity: input.severity,
    category: input.category,
    confidence: input.confidence,
    score: scoreFinding(input.severity, input.confidence),
    evidence_type: input.evidence_type,
    evidence_summary: input.evidence_summary,
    rule_id: input.rule_id,
    file_refs: input.file_refs ?? [],
    recommendation: recommendationFor(input.rule_id, input.severity)
  });
}

function recommendationFor(ruleId, severity) {
  if (severity === "HIGH" || severity === "CRITICAL") return "Disable the extension until the finding is reviewed and the publisher is verified.";
  if (ruleId === "secret-access") return "Review why this extension needs credential access and run dynamic sandbox validation before trusting it.";
  if (ruleId === "process-execution") return "Confirm the process execution path is required for the extension's stated function.";
  if (ruleId === "network-access") return "Review destination domains and payload content before allowing in sensitive workspaces.";
  return "Review evidence and allowlist only after confirming expected behavior.";
}

function buildReport(extensions, posture_metrics = []) {
  const summary = extensions.reduce(
    (acc, extension) => {
      acc.total_extensions += 1;
      acc.by_severity[extension.severity] = (acc.by_severity[extension.severity] ?? 0) + 1;
      acc.by_verdict[extension.verdict] = (acc.by_verdict[extension.verdict] ?? 0) + 1;
      acc.max_score = Math.max(acc.max_score, extension.risk_score);
      acc.posture_failures = posture_metrics.filter((metric) => metric.status === "failure").length;
      acc.posture_warnings = posture_metrics.filter((metric) => metric.status === "warning").length;
      return acc;
    },
    { total_extensions: 0, by_severity: {}, by_verdict: {}, max_score: 0, posture_failures: 0, posture_warnings: 0 }
  );

  return {
    schema_version: "0.1.0",
    scan_id: `scan_${new Date().toISOString().replaceAll(/[-:.TZ]/g, "").slice(0, 14)}`,
    created_at: new Date().toISOString(),
    privacy_mode: "metadata-and-static-features",
    summary,
    posture_metrics,
    extensions
  };
}

function buildPostureMetrics(extensions, settingsPosture) {
  const sideloaded = extensions.filter((extension) => extension.source === "vsix");
  const startup = extensions.filter((extension) => extension.capabilities.some((capability) => capability.id === "startup_activation" || capability.id === "broad_activation"));
  const startupUntrusted = startup.filter((extension) => !isTrustedPublisher(extension.publisher));
  const mcpTooling = extensions.filter((extension) => extension.capabilities.some((capability) => capability.id === "mcp_or_ai_tooling"));
  const metrics = [
    {
      id: "extension-startup",
      label: "Startup activation",
      status: startupUntrusted.length ? "warning" : "success",
      score: startupUntrusted.length ? 0.5 : 0,
      count: startup.length,
      reason: startupUntrusted.length
        ? `${startupUntrusted.length} startup extension(s) are not in the local trusted-publisher allowlist.`
        : startup.length ? `${startup.length} startup extension(s), all from locally trusted publishers.` : "No startup-activated extensions found.",
      extension_ids: startupUntrusted.map((extension) => extension.extension_id)
    },
    {
      id: "sideloaded-extensions",
      label: "Sideloaded extensions",
      status: sideloaded.length ? "failure" : "success",
      score: sideloaded.length ? 1 : 0,
      count: sideloaded.length,
      reason: sideloaded.length ? `${sideloaded.length} VSIX-installed extension(s) bypass marketplace install flow.` : "No VSIX sideloaded extensions found.",
      extension_ids: sideloaded.map((extension) => extension.extension_id)
    },
    {
      id: "mcp-ai-tooling",
      label: "MCP / AI tool contributions",
      status: mcpTooling.length ? "warning" : "success",
      score: mcpTooling.length ? 0.5 : 0,
      count: mcpTooling.length,
      reason: mcpTooling.length ? `${mcpTooling.length} extension(s) contribute MCP or language-model tooling.` : "No MCP or language-model tool contributions found.",
      extension_ids: mcpTooling.map((extension) => extension.extension_id)
    },
    {
      id: "extension-trust-overrides",
      label: "Workspace trust overrides",
      status: settingsPosture.trust_overrides.length ? "failure" : settingsPosture.settings_found ? "success" : "skipped",
      score: settingsPosture.trust_overrides.length ? 1 : 0,
      count: settingsPosture.trust_overrides.length,
      reason: settingsPosture.settings_found
        ? settingsPosture.trust_overrides.length ? `${settingsPosture.trust_overrides.length} extension trust override(s) found.` : "No extension trust overrides found."
        : "No VS Code user settings file found.",
      extension_ids: settingsPosture.trust_overrides
    },
    {
      id: "workspace-trust",
      label: "Workspace Trust",
      status: settingsPosture.workspace_trust_enabled === false ? "failure" : settingsPosture.settings_found ? "success" : "skipped",
      score: settingsPosture.workspace_trust_enabled === false ? 1 : 0,
      count: settingsPosture.workspace_trust_enabled === false ? 1 : 0,
      reason: settingsPosture.settings_found
        ? settingsPosture.workspace_trust_enabled === false
          ? "Workspace Trust is disabled, allowing extensions and tasks to run with fewer guardrails in unfamiliar repositories."
          : "Workspace Trust is not disabled in user settings."
        : "No VS Code user settings file found.",
      extension_ids: []
    },
    {
      id: "automatic-tasks",
      label: "Automatic tasks",
      status: settingsPosture.task_auto === "on" ? "failure" : settingsPosture.task_auto === "default" || settingsPosture.task_auto === undefined ? "success" : "warning",
      score: settingsPosture.task_auto === "on" ? 1 : settingsPosture.task_auto ? 0.5 : 0,
      count: settingsPosture.task_auto === "on" ? 1 : 0,
      reason: settingsPosture.task_auto === "on"
        ? "Automatic tasks are enabled. Repositories can trigger task execution without enough friction."
        : "Automatic task execution is not globally enabled.",
      extension_ids: []
    },
    {
      id: "agent-tool-auto-approve",
      label: "Agent tool auto-approve",
      status: hasUnsafeAutoApprove(settingsPosture) ? "failure" : settingsPosture.settings_found ? "success" : "skipped",
      score: hasUnsafeAutoApprove(settingsPosture) ? 1 : 0,
      count: hasUnsafeAutoApprove(settingsPosture) ? 1 : 0,
      reason: hasUnsafeAutoApprove(settingsPosture)
        ? "One or more AI tool auto-approval settings are enabled for global, terminal, or URL tools."
        : settingsPosture.settings_found ? "No unsafe AI tool auto-approval settings found." : "No VS Code user settings file found.",
      extension_ids: []
    },
    {
      id: "registry-verification",
      label: "Registry verification",
      status: "skipped",
      score: null,
      count: 0,
      reason: "Not run locally yet. runner.py verifies ghost, impersonation, and unpublished versions through Marketplace/OpenVSX APIs.",
      extension_ids: []
    },
    {
      id: "dependency-osv",
      label: "Dependency vulnerability check",
      status: "skipped",
      score: null,
      count: 0,
      reason: "Not run locally yet. runner.py checks extension npm dependencies through OSV and flags malicious packages separately.",
      extension_ids: []
    }
  ];
  return metrics;
}

function hasUnsafeAutoApprove(settings) {
  return Boolean(
    settings.global_auto_approve === true ||
    settings.terminal_ignore_defaults === true ||
    settings.url_auto_approve === true ||
    (settings.terminal_auto_approve && Object.keys(settings.terminal_auto_approve).length > 0)
  );
}

function walkFiles(root, limit, result = [], state = { depth: 0 }) {
  if (result.length >= limit) return result;
  if (state.depth > 3) return result;
  for (const entry of safeReaddir(root)) {
    const path = join(root, entry);
    const stats = safeStat(path);
    if (!stats) continue;
    if (stats.isDirectory()) {
      if (SKIP_DIRS.has(entry)) continue;
      walkFiles(path, limit, result, { depth: state.depth + 1 });
    } else if (stats.isFile()) {
      result.push(path);
    }
    if (result.length >= limit) break;
  }
  return result;
}

function hashFiles(root, files) {
  const hash = createHash("sha256");
  for (const file of files.slice().sort()) {
    hash.update(relative(root, file));
    hash.update(safeRead(file, 64_000));
  }
  return hash.digest("hex");
}

function isTextFile(file) {
  return [...TEXT_EXTENSIONS].some((extension) => file.endsWith(extension));
}

function isExecutableTextFile(file) {
  return [...EXECUTABLE_TEXT_EXTENSIONS].some((extension) => file.endsWith(extension));
}

function isBundledOrMinified(path) {
  return /\.min\.(js|mjs|cjs)$/.test(path) || /(^|\/)(vendor|vendors|webpack|bundle|bundles)\//i.test(path);
}

function safeRead(file, maxBytes) {
  try {
    const fd = openSync(file, "r");
    try {
      const buf = Buffer.allocUnsafe(maxBytes);
      const bytesRead = readSync(fd, buf, 0, maxBytes, 0);
      return buf.subarray(0, bytesRead).toString("utf8");
    } finally {
      closeSync(fd);
    }
  } catch {
    return "";
  }
}

function safeReaddir(path) {
  try {
    return readdirSync(path);
  } catch {
    return [];
  }
}

function safeStat(path) {
  try {
    return statSync(path);
  } catch {
    return null;
  }
}

function incrementCapability(map, capability) {
  map.set(capability, (map.get(capability) ?? 0) + 1);
}

function matchXml(xml, tag) {
  const match = xml.match(new RegExp(`<${tag}[^>]*>([^<]+)</${tag}>`, "i"));
  return match?.[1]?.trim();
}
