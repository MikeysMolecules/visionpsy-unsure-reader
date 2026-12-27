// Local stdio MCP server for visionpsy-unsure-reader. JSON-RPC 2.0, newline delimited. Read only, offline.
import { checkText, checkDocument, scanPath, listChecks, VERSION, MAX_MCP_LINE_BYTES, MAX_FILE_BYTES, redact } from "./engine.mjs";
import { parseJsonStrict, isObject } from "./security.mjs";

export const MCP_PROTOCOL_VERSION = "2024-11-05";

export const TOOLS = Object.freeze([
  {
    name: "check_reading",
    description: "Read only offline check of a saved image, OCR, or vision agent reading. Says TRUSTED, VERIFY_FIELD, or UNSURE / REFUSE_TO_GUESS with per field confidence and plain retake instructions.",
    inputSchema: {
      type: "object",
      properties: {
        document: { description: "Inline image reading object, or an object with a readings array." },
        text: { type: "string", description: "Raw JSON reading text, checked with duplicate key detection." },
        path: { type: "string", description: "Path to a local .json reading or a directory of .json readings, inside the allowed root." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "list_reader_checks",
    description: "List the four deterministic checks and rule ids used by check_reading.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
]);

function rpcResult(id, result) { return { jsonrpc: "2.0", id, result }; }
function rpcError(id, code, message) { return { jsonrpc: "2.0", id, error: { code, message: redact(message) } }; }

function hasPollutionKey(value, depth) {
  if (depth > 70 || value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some((v) => hasPollutionKey(v, depth + 1));
  for (const key of Object.keys(value)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") return true;
    if (hasPollutionKey(value[key], depth + 1)) return true;
  }
  return false;
}

function toolReply(id, payload, isError) {
  return rpcResult(id, {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    structuredContent: payload,
    isError: Boolean(isError),
  });
}

function runCheck(args, rootDir) {
  const allowed = ["document", "text", "path"];
  for (const k of Object.keys(args)) if (!allowed.includes(k)) return { error: "Unknown argument." };
  const given = allowed.filter((k) => Object.prototype.hasOwnProperty.call(args, k));
  if (given.length !== 1) return { error: "Provide exactly one of document, text, or path." };
  if (given[0] === "path") {
    if (typeof args.path !== "string") return { error: "path must be a string." };
    return { result: scanPath(args.path, { rootDir: rootDir || process.cwd() }) };
  }
  if (given[0] === "text") {
    if (typeof args.text !== "string") return { error: "text must be a string." };
    return { result: checkText(args.text) };
  }
  if (args.document === null || typeof args.document !== "object") return { error: "document must be an object or array." };
  return { result: checkDocument(args.document) };
}

export function handleMcpLine(raw, { rootDir = process.cwd() } = {}) {
  if (typeof raw !== "string") return rpcError(null, -32600, "Invalid Request");
  if (Buffer.byteLength(raw, "utf8") > MAX_MCP_LINE_BYTES) return rpcError(null, -32600, "Request exceeds the 2 MB limit");
  const parsed = parseJsonStrict(raw);
  if (!parsed.ok) {
    if (parsed.code === "VUR001") return rpcError(null, -32700, "Parse error");
    return rpcError(null, -32600, parsed.message);
  }
  const msg = parsed.value;
  if (Array.isArray(msg)) return rpcError(null, -32600, "Batch requests are not supported");
  if (!isObject(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return rpcError(null, -32600, "Invalid JSON-RPC 2.0 request");
  const hasId = Object.prototype.hasOwnProperty.call(msg, "id");
  const id = hasId ? msg.id : null;
  if (hasId && !(id === null || typeof id === "string" || typeof id === "number")) return rpcError(null, -32600, "Invalid id");
  if (!hasId) return null;
  if (msg.method === "initialize") {
    return rpcResult(id, { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: { name: "visionpsy-unsure-reader", version: VERSION } });
  }
  if (msg.method === "ping") return rpcResult(id, {});
  if (msg.method === "tools/list") return rpcResult(id, { tools: TOOLS });
  if (msg.method === "tools/call") {
    const params = msg.params;
    if (!isObject(params) || typeof params.name !== "string") return rpcError(id, -32602, "Invalid params");
    if (hasPollutionKey(params, 0)) return rpcError(id, -32602, "Prototype pollution key rejected");
    const args = Object.prototype.hasOwnProperty.call(params, "arguments") ? params.arguments : {};
    if (!isObject(args)) return rpcError(id, -32602, "arguments must be an object");
    if (params.name === "list_reader_checks") {
      if (Object.keys(args).length) return rpcError(id, -32602, "list_reader_checks takes no arguments");
      return toolReply(id, listChecks(), false);
    }
    if (params.name === "check_reading") {
      let out;
      try { out = runCheck(args, rootDir); } catch { out = { error: "check failed" }; }
      if (out.error) return rpcError(id, -32602, out.error);
      return toolReply(id, out.result, out.result.exit_code !== 0);
    }
    return rpcError(id, -32602, "Unknown tool");
  }
  return rpcError(id, -32601, "Method not found");
}

export function resolveRoot(env = process.env) {
  const v = env.VISIONPSY_UNSURE_READER_ROOT;
  return typeof v === "string" && v.trim() !== "" ? v : process.cwd();
}
