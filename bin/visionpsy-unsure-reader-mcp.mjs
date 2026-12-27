#!/usr/bin/env node
// stdio transport for the visionpsy-unsure-reader MCP server. Never calls the exit function.
import { handleMcpLine, resolveRoot } from "../src/mcp.mjs";
import { MAX_MCP_LINE_BYTES } from "../src/engine.mjs";

const rootDir = resolveRoot();
let buffer = Buffer.alloc(0);
let dropping = false;

function send(msg) {
  if (msg === null || msg === undefined) return;
  process.stdout.write(JSON.stringify(msg) + "\n");
}

function replyError(id, code, message) {
  send({ jsonrpc: "2.0", id, error: { code, message } });
}

function dispatch(line) {
  if (line.trim() === "") return;
  let reply;
  try { reply = handleMcpLine(line, { rootDir }); } catch { reply = { jsonrpc: "2.0", id: null, error: { code: -32603, message: "Internal error" } }; }
  send(reply);
}

process.stdin.on("data", (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  for (;;) {
    const nl = buffer.indexOf(10);
    if (nl === -1) break;
    const lineBuf = buffer.subarray(0, nl);
    buffer = buffer.subarray(nl + 1);
    if (dropping) { dropping = false; continue; }
    if (lineBuf.length > MAX_MCP_LINE_BYTES) { replyError(null, -32600, "Request exceeds the 2 MB limit"); continue; }
    dispatch(lineBuf.toString("utf8").replace(/\r$/, ""));
  }
  if (buffer.length > MAX_MCP_LINE_BYTES) {
    if (!dropping) replyError(null, -32600, "Request exceeds the 2 MB limit");
    dropping = true;
    buffer = Buffer.alloc(0);
  }
});
process.stdin.on("end", () => {
  if (!dropping && buffer.length && buffer.toString("utf8").trim() !== "") dispatch(buffer.toString("utf8"));
  process.exitCode = 0;
});
process.stdout.on("error", () => { process.exitCode = 1; });
