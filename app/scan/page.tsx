"use client";

import { Download, FolderSearch, RefreshCw, Search, Upload } from "lucide-react";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { useScan } from "../providers";
import type { ScanReport } from "../types";

export default function ScanPage() {
  const { report, inventory, isScanning, isLoadingInventory, error, scanLocal, scanPaths, refreshInventory, loadReport } = useScan();
  const [query, setQuery] = useState("");
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(new Set());
  const [customPaths, setCustomPaths] = useState("");

  useEffect(() => {
    refreshInventory();
  }, [refreshInventory]);

  const filteredInventory = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return inventory.filter((target) => !normalized || `${target.type} ${target.path}`.toLowerCase().includes(normalized));
  }, [inventory, query]);

  const selectedList = [...selectedPaths];
  const customList = customPaths.split("\n").map((path) => path.trim()).filter(Boolean);

  function togglePath(path: string) {
    setSelectedPaths((current) => {
      const next = new Set(current);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  }

  async function importReport(file: File) {
    loadReport(JSON.parse(await file.text()) as ScanReport);
  }

  function exportReport() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${report.scan_id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <main className="scanPage">
      <header className="pageHeader compact">
        <div>
          <p className="eyebrow">Real extension scanner</p>
          <h1>Scan installed extensions</h1>
        </div>
        <div className="headerActions">
          <button className="secondaryButton" onClick={refreshInventory} disabled={isLoadingInventory}>
            <RefreshCw size={17} />
            {isLoadingInventory ? "Refreshing" : "Refresh inventory"}
          </button>
          <button className="primaryButton" onClick={scanLocal} disabled={isScanning}>
            <FolderSearch size={17} />
            {isScanning ? "Scanning" : "Scan all installed"}
          </button>
        </div>
      </header>

      {error ? <div className="alertBanner">{error}</div> : null}

      <section className="scanLayout">
        <article className="inventoryPanel">
          <div className="panelTitle">
            <h2>Discovered extension installs</h2>
            <span>{inventory.length} targets</span>
          </div>
          <div className="searchBox slim">
            <Search size={17} />
            <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Filter installed extension paths" />
          </div>
          <div className="inventoryList">
            {filteredInventory.length ? filteredInventory.map((target) => (
              <label className="inventoryRow" key={`${target.type}:${target.path}`}>
                <input type="checkbox" checked={selectedPaths.has(target.path)} onChange={() => togglePath(target.path)} />
                <span>
                  <strong>{target.type}</strong>
                  <small>{target.path}</small>
                </span>
              </label>
            )) : (
              <div className="emptyBlock">
                <p>No installed extensions found in known VS Code, Cursor, VSCodium, Windsurf, or JetBrains locations.</p>
              </div>
            )}
          </div>
        </article>

        <aside className="scanActionsPanel">
          <h2>Selected scan</h2>
          <p className="mutedText">Scan selected installed extensions or paste exact extension directories. The website scans real local files through the server API.</p>
          <button className="primaryButton wide" onClick={() => scanPaths(selectedList)} disabled={!selectedList.length || isScanning}>
            Scan {selectedList.length} selected
          </button>
          <label className="pathInput">
            Custom extension directories
            <textarea value={customPaths} onChange={(event) => setCustomPaths(event.target.value)} placeholder="/home/me/.vscode/extensions/publisher.extension-version" />
          </label>
          <button className="secondaryButton wide" onClick={() => scanPaths(customList)} disabled={!customList.length || isScanning}>
            Scan custom paths
          </button>
          <div className="importExport">
            <label className="secondaryButton">
              <Upload size={17} />
              Import report
              <input type="file" accept="application/json,.json" onChange={(event) => event.target.files?.[0] && importReport(event.target.files[0])} />
            </label>
            <button className="secondaryButton" onClick={exportReport} disabled={!report}>
              <Download size={17} />
              Export report
            </button>
          </div>
          {report ? (
            <Link className="reportLink" href="/extensions">
              Latest report: {report.summary.total_extensions} extensions / max score {report.summary.max_score}
            </Link>
          ) : null}
        </aside>
      </section>
    </main>
  );
}
