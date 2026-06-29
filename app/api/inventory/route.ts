import { NextResponse } from "next/server";
import { discoverLocalInstallations } from "../../../lib/scanner.js";

export const runtime = "nodejs";

export async function GET() {
  return NextResponse.json({
    targets: discoverLocalInstallations()
  });
}
