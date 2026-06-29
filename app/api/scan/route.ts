import { NextResponse } from "next/server";
import { z } from "zod";
import { scanTargets } from "../../../lib/scanner.js";

export const runtime = "nodejs";

const ScanRequest = z.object({
  mode: z.enum(["local", "paths"]).default("local"),
  paths: z.array(z.string().min(1)).default([])
});

type ScanOptions = {
  includeFixtures?: boolean;
  allLocal?: boolean;
  paths?: string[];
  latestOnly?: boolean;
};

const runScan = scanTargets as (options: ScanOptions) => unknown;

export async function POST(request: Request) {
  const parsed = ScanRequest.safeParse(await request.json().catch(() => ({})));
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid scan request", details: parsed.error.flatten() }, { status: 400 });
  }

  const { mode, paths } = parsed.data;
  const report = runScan({
    includeFixtures: false,
    allLocal: mode === "local",
    paths: mode === "paths" ? paths : [],
    latestOnly: mode === "local"
  });

  return NextResponse.json(report);
}
