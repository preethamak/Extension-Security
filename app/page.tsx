"use client";

import {
  Activity,
  ArrowRight,
  Box,
  CheckCircle2,
  CircuitBoard,
  FolderSearch,
  RadioTower,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Zap
} from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  catalogSections,
  dimensionAverages,
  extensionSourceBreakdown,
  postureMetricCards,
  postureStatusCounts,
  quickFilters,
  riskBandPercentages,
  topRiskExtensions,
  verifiedLikeVendors
} from "./lib/analytics";
import { useScan } from "./providers";

export default function DashboardPage() {
  const { report, scanLocal, isScanning, error } = useScan();
  const bands = riskBandPercentages(report);
  const posture = postureMetricCards(report);
  const postureStatus = postureStatusCounts(report);
  const filters = quickFilters(report);
  const sources = extensionSourceBreakdown(report);
  const dimensions = dimensionAverages(report);
  const catalog = catalogSections(report);
  const suspicious = topRiskExtensions(report, 12).filter((extension) => extension.verdict === "suspicious");
  const reviewQueue = topRiskExtensions(report, 8).filter((extension) => extension.verdict === "review");
  const trustedCount = verifiedLikeVendors(report);

  return (
    <main className="controlRoom">
      <section className="controlHero">
        <div className="heroPanel">
          <div className="scanPill">
            <CircuitBoard size={16} />
            Agentless local scanner
          </div>
          <h1>IDE extension risk command center</h1>
          <p>
            Inventory installed VS Code and JetBrains extensions, evaluate posture controls, surface MCP/AI-tool exposure, and explain every score with evidence.
          </p>
          <div className="heroActions">
            <button className="primaryButton glowButton" onClick={scanLocal} disabled={isScanning}>
              <FolderSearch size={18} />
              {isScanning ? "Scanning local IDEs" : "Scan installed extensions"}
            </button>
            <Link className="secondaryButton" href="/scan">
              Select targets
              <ArrowRight size={16} />
            </Link>
          </div>
          {error ? <div className="alertBanner">{error}</div> : null}
        </div>

        <div className="radarPanel">
          <div className="radarCore">
            <span>{report?.summary.total_extensions ?? 0}</span>
            <small>extensions</small>
          </div>
          <div className="radarMetrics">
            <MetricTiny label="Failures" value={report?.summary.posture_failures ?? 0} tone="red" />
            <MetricTiny label="Warnings" value={report?.summary.posture_warnings ?? 0} tone="amber" />
            <MetricTiny label="Trusted vendors" value={trustedCount} tone="green" />
          </div>
        </div>
      </section>

      <section className="signalStrip">
        {filters.map((filter) => (
          <Link key={filter.label} href="/extensions" className="signalCard">
            <span>{filter.label}</span>
            <strong>{filter.value.toLocaleString()}</strong>
          </Link>
        ))}
      </section>

      <section className="insightGrid">
        <article className="insightCard postureRing">
          <PanelTitle icon={<Activity size={18} />} title="Posture checks" meta={`${posture.length || 0} metrics`} />
          <ResponsiveContainer width="100%" height={250}>
            <PieChart>
              <Pie data={postureStatus} dataKey="value" nameKey="name" innerRadius={64} outerRadius={96} paddingAngle={4}>
                {postureStatus.map((item) => <Cell key={item.name} fill={item.fill} />)}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
          <div className="ringLegend">
            {postureStatus.map((item) => <span key={item.name}><i style={{ background: item.fill }} />{item.name}: {item.value}</span>)}
          </div>
        </article>

        <article className="insightCard">
          <PanelTitle icon={<ShieldAlert size={18} />} title="Risk bands" meta="latest scan" />
          <div className="riskBands">
            <RiskBand label="High" value={bands.high} />
            <RiskBand label="Medium" value={bands.medium} />
            <RiskBand label="Low" value={bands.low} />
          </div>
        </article>

        <article className="insightCard wide">
          <PanelTitle icon={<Box size={18} />} title="Install sources" meta="gallery vs sideloaded" />
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={sources}>
              <XAxis dataKey="name" tickLine={false} axisLine={false} />
              <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
              <Tooltip />
              <Bar dataKey="value" radius={[10, 10, 0, 0]} fill="#171717" />
            </BarChart>
          </ResponsiveContainer>
        </article>

        <article className="insightCard wide dimensionPanel">
          <PanelTitle icon={<ShieldCheck size={18} />} title="Risk dimensions" meta="weighted and capped" />
          {dimensions.length ? (
            <ResponsiveContainer width="100%" height={250}>
              <BarChart data={dimensions} layout="vertical" margin={{ left: 20, right: 16 }}>
                <XAxis type="number" domain={[0, 100]} hide />
                <YAxis type="category" dataKey="name" width={132} tickLine={false} axisLine={false} />
                <Tooltip />
                <Bar dataKey="score" radius={[0, 10, 10, 0]} fill="#0f766e" />
              </BarChart>
            </ResponsiveContainer>
          ) : <p className="mutedBlock">Run a scan to see dimension scores.</p>}
        </article>
      </section>

      <section className="catalogBoard">
        {catalog.map((section) => (
          <article key={section.title} className="catalogPanel">
            <div className="catalogTitle">
              <div>
                <h2>{section.title}</h2>
                <p>{section.subtitle}</p>
              </div>
              <span>{section.items.length}</span>
            </div>
            <div className="catalogList">
              {section.items.length ? section.items.map((extension) => (
                <Link key={extension.instance_id} href={`/extensions?selected=${extension.instance_id}`} className="catalogItem">
                  <span>
                    <strong>{extension.name}</strong>
                    <small>{extension.description || extension.extension_id}</small>
                  </span>
                  <i className={`badge verdict-${extension.verdict}`}>{extension.verdict}</i>
                  <b>{extension.risk_score}</b>
                </Link>
              )) : <p className="mutedBlock">No extensions in this queue.</p>}
            </div>
          </article>
        ))}
      </section>

      <section className="postureBoard">
        {posture.length ? posture.map((metric) => (
          <Link key={metric.id} href="/metrics" className={`postureTile posture-${metric.status}`}>
            <div>
              {metric.status === "failure" ? <TriangleAlert size={18} /> : metric.status === "warning" ? <RadioTower size={18} /> : <CheckCircle2 size={18} />}
              <span>{metric.status}</span>
            </div>
            <strong>{metric.label}</strong>
            <p>{metric.reason}</p>
            <small>{metric.count} affected</small>
          </Link>
        )) : (
          <div className="emptyHero">
            <h2>No scan loaded</h2>
            <p>Run the local scanner to populate posture checks from installed extension metadata and IDE settings.</p>
          </div>
        )}
      </section>

      <section className="queueGrid">
        <ExtensionQueue
          title="Suspicious evidence"
          icon={<Zap size={18} />}
          items={suspicious}
          empty="No suspicious static evidence chains found."
        />
        <ExtensionQueue
          title="Review queue"
          icon={<ShieldCheck size={18} />}
          items={reviewQueue}
          empty="No review items yet. Run a scan."
        />
      </section>
    </main>
  );
}

function MetricTiny({ label, value, tone }: { label: string; value: number; tone: "red" | "amber" | "green" }) {
  return (
    <div className={`metricTiny ${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function PanelTitle({ icon, title, meta }: { icon: ReactNode; title: string; meta: string }) {
  return (
    <div className="panelTitle">
      <h2>{icon}{title}</h2>
      <span>{meta}</span>
    </div>
  );
}

function RiskBand({ label, value }: { label: string; value: number }) {
  return (
    <div className={`riskBand ${label.toLowerCase()}`}>
      <div>
        <span>{label}</span>
        <strong>{value}%</strong>
      </div>
      <i style={{ width: `${Math.max(4, value)}%` }} />
    </div>
  );
}

function ExtensionQueue({ title, icon, items, empty }: {
  title: string;
  icon: ReactNode;
  items: ReturnType<typeof topRiskExtensions>;
  empty: string;
}) {
  return (
    <article className="queuePanel">
      <PanelTitle icon={icon} title={title} meta={`${items.length} extensions`} />
      <div className="queueList">
        {items.length ? items.map((extension) => (
          <Link key={extension.instance_id} href={`/extensions?selected=${extension.instance_id}`} className="queueItem">
            <span>
              <strong>{extension.name}</strong>
              <small>{extension.publisher} / {extension.source || "unknown"} / {extension.version}</small>
            </span>
            <b>{extension.risk_score}</b>
          </Link>
        )) : <p className="mutedBlock">{empty}</p>}
      </div>
    </article>
  );
}
