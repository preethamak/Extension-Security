import { Activity, Binary, FileKey, GitBranch, Globe, PackageCheck, ShieldCheck, Sparkles, Terminal } from "lucide-react";

const metrics = [
  {
    name: "Source integrity",
    icon: <GitBranch size={18} />,
    severity: "weighted",
    text: "Publisher allowlist, repository metadata, sideloaded VSIX installs, private metadata, and pre-release builds. Provenance raises review pressure but never proves malware by itself."
  },
  {
    name: "Execution surface",
    icon: <Terminal size={18} />,
    severity: "weighted",
    text: "Startup activation, broad activation, lifecycle scripts, dynamic code loading, process execution, native artifacts, debuggers, tasks, terminal hooks, and IDE actions."
  },
  {
    name: "Data exposure",
    icon: <FileKey size={18} />,
    severity: "high weight",
    text: "Credential file references, file reads, network egress, destructive operations, and same-file correlations. High scores require evidence chains, not isolated strings."
  },
  {
    name: "Agentic surface",
    icon: <Sparkles size={18} />,
    severity: "policy gated",
    text: "MCP server providers and language model tools are treated as agent permissions. The right action is allow/ask policy, not automatic blocking."
  },
  {
    name: "Supply chain",
    icon: <Binary size={18} />,
    severity: "review",
    text: "Opaque binaries, JARs, native modules, install scripts, VSIX installs, and private distribution. These require provenance, hashes, and owner approval."
  },
  {
    name: "Maintenance posture",
    icon: <ShieldCheck size={18} />,
    severity: "low weight",
    text: "Pinned versions and missing marketplace metadata. Low-weight operational signals are capped so they cannot dominate the verdict."
  },
  {
    name: "Posture signals",
    icon: <PackageCheck size={18} />,
    severity: "LOW base",
    text: "Manifest capabilities such as broad activation, debuggers, tasks, install scripts, JetBrains actions, and runtime hooks. These explain exposure but do not prove malicious behavior."
  },
  {
    name: "Sensitive file references",
    icon: <FileKey size={18} />,
    severity: "LOW/MEDIUM",
    text: "Credential-like paths are review-only until executable code also reads those files. Documentation strings and configuration references are not enough."
  },
  {
    name: "Network egress",
    icon: <Globe size={18} />,
    severity: "LOW base",
    text: "HTTP clients, fetch, WebSocket, or Java/Kotlin network APIs. Common for real extensions, so this only raises posture risk by itself."
  },
  {
    name: "Process execution",
    icon: <Terminal size={18} />,
    severity: "LOW base",
    text: "Shell execution, child processes, Java ProcessBuilder, or runtime exec APIs. Common for language servers and CLIs, so not malicious alone."
  },
  {
    name: "Packed or native artifacts",
    icon: <Binary size={18} />,
    severity: "MEDIUM base",
    text: "Native modules, JARs, DLLs, dylibs, shared objects, executables, or opaque binaries."
  },
  {
    name: "Correlated behavior chain",
    icon: <Activity size={18} />,
    severity: "HIGH/CRITICAL",
    text: "High risk requires same-file evidence such as credential file read plus network sink. Critical requires destructive file activity plus transfer/archive indicators."
  }
];

export default function MetricsPage() {
  return (
    <main className="metricsPage">
      <header className="pageHeader compact">
        <div>
          <p className="eyebrow">Classification model</p>
          <h1>Metrics behind every verdict</h1>
        </div>
      </header>

      <section className="modelSummary">
        <article>
          <h2>False-positive control</h2>
          <p>Single powerful APIs are not treated as malicious. Developer tools often need file, network, process, debugger, and terminal access. The scanner marks those as exposure until executable evidence forms a harmful chain.</p>
        </article>
        <article>
          <h2>Weighted dimensions</h2>
          <p>Dimensions are capped by impact weight, following the Armor ADK pattern: low-weight metadata cannot turn a reputable extension into a high-risk item. Data-exposure chains carry the highest weight.</p>
        </article>
        <article>
          <h2>Verdict ladder</h2>
          <p><b>clean</b> means no risky indicators. <b>review</b> means expected but sensitive capability. <b>suspicious</b> means correlated executable evidence. <b>malicious</b> is reserved for known-bad intelligence or runtime proof.</p>
        </article>
      </section>

      <section className="metricCards">
        {metrics.map((metric) => (
          <article key={metric.name}>
            <div>{metric.icon}</div>
            <span>{metric.severity}</span>
            <h2>{metric.name}</h2>
            <p>{metric.text}</p>
          </article>
        ))}
      </section>
    </main>
  );
}
