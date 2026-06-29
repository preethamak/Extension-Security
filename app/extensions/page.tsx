"use client";

import { BadgeCheck, ChevronRight, FileWarning, Search } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import { useScan } from "../providers";
import type { ExtensionReport, Severity } from "../types";

const severityOrder: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1
};

export default function ExtensionsPage() {
  return (
    <Suspense>
      <ExtensionsContent />
    </Suspense>
  );
}

function ExtensionsContent() {
  const params = useSearchParams();
  const { report } = useScan();
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<"ALL" | Severity>("ALL");
  const [selectedInstance, setSelectedInstance] = useState(params.get("selected") ?? "");

  const extensions = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return (report?.extensions ?? [])
      .filter((extension) => severity === "ALL" || extension.severity === severity)
      .filter((extension) => {
        if (!normalized) return true;
        return [
          extension.name,
          extension.publisher,
          extension.description,
          extension.categories.join(" "),
          extension.extension_id,
          extension.install_path,
          extension.verdict,
          extension.findings.map((finding) => finding.rule_id).join(" ")
        ].join(" ").toLowerCase().includes(normalized);
      })
      .sort((a, b) => b.risk_score - a.risk_score || severityOrder[b.severity] - severityOrder[a.severity]);
  }, [query, report, severity]);

  const selected = extensions.find((extension) => extension.instance_id === selectedInstance) ?? extensions[0] ?? null;

  return (
    <main className="extensionsPage">
      <header className="pageHeader compact">
        <div>
          <p className="eyebrow">Extension evidence</p>
          <h1>Inventory and findings</h1>
        </div>
      </header>

      <section className="extensionsLayout">
        <article className="extensionListPanel">
          <div className="toolbar compactToolbar">
            <div className="searchBox slim">
              <Search size={17} />
              <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search extension, publisher, path, rule" />
            </div>
            <div className="filters">
              {(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const).map((item) => (
                <button key={item} className={severity === item ? "active" : ""} onClick={() => setSeverity(item)}>{item}</button>
              ))}
            </div>
          </div>
          <div className="tableHead extensionHead">
            <span>Extension</span>
            <span>Verdict</span>
            <span>Severity</span>
            <span>Score</span>
          </div>
          <div className="extensionRows">
            {extensions.length ? extensions.map((extension) => (
              <button
                key={extension.instance_id}
                className={`extensionRow ${selected?.instance_id === extension.instance_id ? "selected" : ""}`}
                onClick={() => setSelectedInstance(extension.instance_id)}
              >
                <span>
                  <strong>{extension.name}</strong>
                  <small>{extension.publisher} / {extension.version} / {extension.source || "unknown"}</small>
                  {extension.description ? <small className="descriptionLine">{extension.description}</small> : null}
                  <em>{extension.install_path}</em>
                </span>
                <span className={`badge verdict-${extension.verdict}`}>{extension.verdict}</span>
                <span className={`badge severity-${extension.severity.toLowerCase()}`}>{extension.severity}</span>
                <b>{extension.risk_score}</b>
              </button>
            )) : (
              <div className="emptyBlock">
                <p>No report loaded. Run a real installed-extension scan from the Scan page.</p>
              </div>
            )}
          </div>
        </article>
        <aside className="extensionDetailPanel">
          {selected ? <ExtensionDetail extension={selected} /> : <p className="mutedBlock">Select an extension.</p>}
        </aside>
      </section>
    </main>
  );
}

function ExtensionDetail({ extension }: { extension: ExtensionReport }) {
  return (
    <>
      <div className="detailHeader">
        <div>
          <p className="microLabel">Selected extension</p>
          <h2>{extension.name}</h2>
          <p>{extension.extension_id}</p>
          {extension.description ? <small>{extension.description}</small> : null}
        </div>
        <span className={`badge verdict-${extension.verdict}`}>{extension.verdict}</span>
      </div>

      <div className="detailStats">
        <span><b>{extension.risk_score}</b> score</span>
        <span><b>{extension.findings.length}</b> findings</span>
        <span><b>{extension.risk_dimensions.filter((item) => item.status !== "success").length}</b> dimensions</span>
        <span><b>{extension.scanned_files}</b> files</span>
      </div>

      <section className="evidenceGate">
        <h3><BadgeCheck size={17} /> Why this verdict</h3>
        <p>{extension.verdict_reason}</p>
        <div className="chain">
          {extension.evidence_chain.length ? extension.evidence_chain.map((item) => <span key={item}>{item}</span>) : <span>No malicious evidence chain proven</span>}
        </div>
      </section>

      <section>
        <h3><ChevronRight size={17} /> Risk dimensions</h3>
        <div className="dimensionMatrix">
          {extension.risk_dimensions.length ? extension.risk_dimensions.map((dimension) => (
            <details key={dimension.id} className={`dimensionCard dimension-${dimension.status}`} open={dimension.status !== "success"}>
              <summary>
                <span>
                  <strong>{dimension.label}</strong>
                  <small>{dimension.explanation}</small>
                </span>
                <b>{dimension.effective_score}</b>
              </summary>
              <div className="dimensionSignals">
                {dimension.signals.map((signal) => <span key={signal}>{signal}</span>)}
              </div>
              <p>{dimension.remediation}</p>
            </details>
          )) : <p className="mutedText">This report was generated before dimension scoring. Run a fresh scan.</p>}
        </div>
      </section>

      <section>
        <h3><ChevronRight size={17} /> Capability hits</h3>
        <div className="metricMatrix">
          {extension.capabilities.length ? extension.capabilities.map((capability) => (
            <div key={capability.id}>
              <strong>{capability.id}</strong>
              <span>{capability.count} evidence hits</span>
            </div>
          )) : <p className="mutedText">No risky capabilities found.</p>}
        </div>
      </section>

      <section>
        <h3><BadgeCheck size={17} /> Remediation</h3>
        <div className="remediationList">
          {extension.remediation.map((action) => <p key={action}>{action}</p>)}
        </div>
      </section>

      <section>
        <h3><FileWarning size={17} /> Evidence drilldown</h3>
        <div className="findings">
          {extension.findings.length ? extension.findings.map((finding) => (
            <details key={finding.finding_id} className="findingDetail">
              <summary>
                <span>{finding.rule_id}</span>
                <span className={`badge severity-${finding.severity.toLowerCase()}`}>{finding.severity}</span>
              </summary>
              <p>{finding.evidence_summary}</p>
              <small>{finding.recommendation}</small>
              <code>{finding.file_refs.join(", ") || "manifest"}</code>
            </details>
          )) : <p className="mutedText">No findings.</p>}
        </div>
      </section>
    </>
  );
}
