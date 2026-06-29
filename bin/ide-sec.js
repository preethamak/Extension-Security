#!/usr/bin/env node
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { discoverLocalInstallations, scanTargets } from "../lib/scanner.js";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const args = process.argv.slice(2);
const command = args[0] ?? "help";

if (command === "scan") {
  const report = scanTargets({
    paths: valuesFor("--path"),
    includeFixtures: has("--fixtures"),
    allLocal: has("--all"),
    latestOnly: has("--latest")
  });
  const out = valueFor("--out");
  if (out) {
    writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`Wrote ${out}`);
  } else {
    console.log(JSON.stringify(report, null, 2));
  }
} else if (command === "inventory") {
  const targets = has("--all") ? discoverLocalInstallations() : valuesFor("--path").flatMap((path) => scanTargets({ paths: [path] }).extensions);
  console.log(JSON.stringify(targets, null, 2));
} else if (command === "dashboard") {
  const port = Number(valueFor("--port") ?? 4177);
  runDashboard(port);
} else {
  console.log(`Usage:
  ide-sec scan [--fixtures] [--all] [--latest] [--path <extension-or-dir>] [--out report.json]
  ide-sec inventory [--all]
  ide-sec dashboard [--port 4177]
`);
}

function has(flag) {
  return args.includes(flag);
}

function valueFor(flag) {
  const index = args.indexOf(flag);
  return index >= 0 ? args[index + 1] : undefined;
}

function valuesFor(flag) {
  const values = [];
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] === flag && args[index + 1]) values.push(resolve(args[index + 1]));
  }
  return values;
}

function runDashboard(port) {
  const nextBin = resolve(root, "node_modules", ".bin", process.platform === "win32" ? "next.cmd" : "next");
  const child = spawn(nextBin, ["dev", "-p", String(port), "-H", "127.0.0.1"], {
    cwd: root,
    stdio: "inherit"
  });
  child.on("exit", (code) => {
    process.exitCode = code ?? 0;
  });
}
