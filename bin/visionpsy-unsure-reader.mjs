#!/usr/bin/env node
// visionpsy-unsure-reader CLI. Read only, offline. Uses process.exitCode, never calls the exit function.
import { scanPath, formatHuman, listChecks, VERSION, clean, redact } from "../src/engine.mjs";

process.stdout.on("error", (err) => { if (err && err.code === "EPIPE") process.exitCode = 0; });
process.stderr.on("error", () => { process.exitCode = 1; });

function usage() {
  return [
    "visionpsy-unsure-reader " + VERSION,
    "",
    "Usage: visionpsy-unsure-reader <reading.json|directory> [--json]",
    "       visionpsy-unsure-reader --list-checks [--json]",
    "",
    "Checks a saved image, OCR, or vision agent reading and says TRUSTED, VERIFY_FIELD, or",
    "UNSURE / REFUSE_TO_GUESS, with per field confidence and plain retake instructions.",
    "Exit 0 TRUSTED, 2 VERIFY_FIELD or UNSURE, 1 usage or rejected input. Read only and offline.",
    "",
  ].join("\n");
}

const args = process.argv.slice(2);
let json = false;
let target = null;
let list = false;
let stop = false;
let afterDash = false;

function failUsage(message) {
  process.exitCode = 1;
  if (json) process.stdout.write(JSON.stringify({ tool: "visionpsy-unsure-reader", version: VERSION, verdict: "ERROR", exit_code: 1, error: redact(clean(message)), findings: [], finding_count: 0 }) + "\n");
  else process.stderr.write("visionpsy-unsure-reader: " + redact(clean(message)) + "\n");
  stop = true;
}

for (let i = 0; i < args.length && !stop; i++) {
  const arg = args[i];
  if (!afterDash && arg === "--") { afterDash = true; continue; }
  if (!afterDash && arg === "--json") { json = true; continue; }
  if (!afterDash && (arg === "--help" || arg === "-h")) { process.stdout.write(usage()); process.exitCode = 0; stop = true; continue; }
  if (!afterDash && (arg === "--version" || arg === "-v")) { process.stdout.write(VERSION + "\n"); process.exitCode = 0; stop = true; continue; }
  if (!afterDash && arg === "--list-checks") { list = true; continue; }
  if (!afterDash && arg.startsWith("-") && arg !== "-") { failUsage("unknown option"); continue; }
  if (target === null) target = arg;
  else failUsage("only one path is accepted");
}

if (!stop && list) {
  const out = listChecks();
  if (json) process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  else for (const c of out.checks) process.stdout.write(c.id + "  " + c.title + "\n");
  process.exitCode = 0;
  stop = true;
}

if (!stop && target === null) failUsage("a reading file or directory path is required");

if (!stop) {
  let result;
  try { result = scanPath(target); } catch { result = { tool: "visionpsy-unsure-reader", version: VERSION, verdict: "ERROR", exit_code: 1, error: "scan failed", findings: [], finding_count: 0 }; }
  process.exitCode = result.exit_code;
  if (json) process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  else if (result.exit_code === 1) process.stderr.write(formatHuman(result));
  else process.stdout.write(formatHuman(result));
}
