"use client";

import type { ReactNode } from "react";
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { InventoryTarget, ScanReport } from "./types";

type ScanContextValue = {
  report: ScanReport | null;
  inventory: InventoryTarget[];
  isScanning: boolean;
  isLoadingInventory: boolean;
  error: string;
  scanLocal: () => Promise<void>;
  scanPaths: (paths: string[]) => Promise<void>;
  loadReport: (report: ScanReport) => void;
  clearReport: () => void;
  refreshInventory: () => Promise<void>;
};

const ScanContext = createContext<ScanContextValue | null>(null);
const storageKey = "ide-extension-security:last-report";

export function Providers({ children }: { children: ReactNode }) {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [inventory, setInventory] = useState<InventoryTarget[]>([]);
  const [isScanning, setIsScanning] = useState(false);
  const [isLoadingInventory, setIsLoadingInventory] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const saved = window.localStorage.getItem(storageKey);
    if (!saved) return;
    try {
      setReport(normalizeReport(JSON.parse(saved)));
    } catch {
      window.localStorage.removeItem(storageKey);
    }
  }, []);

  const loadReport = useCallback((nextReport: ScanReport) => {
    const normalized = normalizeReport(nextReport);
    setReport(normalized);
    window.localStorage.setItem(storageKey, JSON.stringify(normalized));
  }, []);

  const clearReport = useCallback(() => {
    setReport(null);
    window.localStorage.removeItem(storageKey);
  }, []);

  const runScan = useCallback(async (body: unknown) => {
    setIsScanning(true);
    setError("");
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body)
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error ?? "Scan failed");
      loadReport(data);
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : "Scan failed");
    } finally {
      setIsScanning(false);
    }
  }, [loadReport]);

  const scanLocal = useCallback(() => runScan({ mode: "local" }), [runScan]);
  const scanPaths = useCallback((paths: string[]) => runScan({ mode: "paths", paths }), [runScan]);

  const refreshInventory = useCallback(async () => {
    setIsLoadingInventory(true);
    setError("");
    try {
      const response = await fetch("/api/inventory");
      const data = await response.json();
      if (!response.ok) throw new Error(data.error ?? "Inventory failed");
      setInventory(data.targets ?? []);
    } catch (inventoryError) {
      setError(inventoryError instanceof Error ? inventoryError.message : "Inventory failed");
    } finally {
      setIsLoadingInventory(false);
    }
  }, []);

  const value = useMemo(() => ({
    report,
    inventory,
    isScanning,
    isLoadingInventory,
    error,
    scanLocal,
    scanPaths,
    loadReport,
    clearReport,
    refreshInventory
  }), [clearReport, error, inventory, isLoadingInventory, isScanning, loadReport, refreshInventory, report, scanLocal, scanPaths]);

  return <ScanContext.Provider value={value}>{children}</ScanContext.Provider>;
}

export function useScan() {
  const context = useContext(ScanContext);
  if (!context) throw new Error("useScan must be used inside Providers");
  return context;
}

function normalizeReport(report: ScanReport): ScanReport {
  return {
    ...report,
    extensions: (report.extensions ?? []).map((extension, index) => ({
      ...extension,
      description: extension.description ?? "",
      categories: extension.categories ?? [],
      repository: extension.repository ?? "",
      risk_dimensions: extension.risk_dimensions ?? [],
      remediation: extension.remediation ?? [],
      instance_id: extension.instance_id || [
        extension.extension_id,
        extension.version,
        extension.install_path,
        extension.artifact_hash,
        index
      ].join(":")
    }))
  };
}
