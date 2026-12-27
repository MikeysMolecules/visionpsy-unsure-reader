import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const CLI = path.join(ROOT, "bin", "visionpsy-unsure-reader.mjs");
export const MCP = path.join(ROOT, "bin", "visionpsy-unsure-reader-mcp.mjs");

export function tmpdir() {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), "vur-"));
}

export function cli(args, opts = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], { cwd: opts.cwd || ROOT, encoding: "utf8", input: opts.input, timeout: 60000, env: { ...process.env, ...(opts.env || {}) } });
  return { code: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

export function mcp(lines, opts = {}) {
  const input = lines.map((l) => (typeof l === "string" ? l : JSON.stringify(l))).join("\n") + "\n";
  const r = spawnSync(process.execPath, [MCP], { cwd: opts.cwd || ROOT, encoding: "utf8", input, timeout: 60000, env: { ...process.env, ...(opts.env || {}) } });
  const out = (r.stdout || "").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
  return { code: r.status, out, stdout: r.stdout || "", stderr: r.stderr || "" };
}

export function call(id, name, args) {
  return { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } };
}

export function fixture(name) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, "fixtures", name), "utf8"));
}

export function fixtureText(name) {
  return fs.readFileSync(path.join(ROOT, "fixtures", name), "utf8");
}

export function ids(result) {
  return [...new Set((result.findings || []).map((f) => f.id))].sort();
}

export function write(dir, name, content) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, content);
  return p;
}

export function loadDemo() {
  const h = fs.readFileSync(path.join(ROOT, "demo", "index.html"), "utf8");
  const js = h.slice(h.indexOf("<script>") + 8, h.lastIndexOf("<\/script>"));
  const els = {};
  const mk = () => ({ children: [], textContent: "", className: "", value: "", appendChild(c) { this.children.push(c); }, removeChild() { this.children.shift(); }, get firstChild() { return this.children[0]; }, setAttribute() {}, addEventListener() {} });
  const doc = { getElementById(id) { return els[id] || (els[id] = mk()); }, createElement() { return mk(); } };
  const win = {};
  new Function("document", "window", js)(doc, win);
  return win.unsureReaderEvaluate;
}

// Build a JSON text of about the requested size by padding one page markdown.
export function paddedBundle(targetBytes, unit, mutate) {
  const base = { pages: [{ url: "https://docs.example.com/docs/big", markdown: "" }] };
  if (mutate) mutate(base);
  const overhead = Buffer.byteLength(JSON.stringify(base), "utf8");
  const unitBytes = Buffer.byteLength(JSON.stringify(unit), "utf8") - 2;
  const count = Math.max(1, Math.floor((targetBytes - overhead) / unitBytes));
  base.pages[0].markdown = unit.repeat(count);
  return JSON.stringify(base);
}
