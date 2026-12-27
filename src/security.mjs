import fs from "node:fs";
import path from "node:path";

const SECURITY_VERSION = "0.1.0";

export const MAX_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_DIR_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_DIR_FILES = 200;
export const MAX_DIR_DEPTH = 16;
export const MAX_JSON_DEPTH = 64;
export const MAX_STRING_CHARS = 2 * 1024 * 1024;
export const MAX_KEY_CHARS = 1024;
export const MAX_ARRAY_ITEMS = 20000;
export const MAX_OBJECT_KEYS = 5000;
export const MAX_JSONL_LINES = 2000;

export const POLLUTION_KEYS = new Set(["__proto__", "prototype", "constructor"]);

export class InputError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "InputError";
    this.code = code;
  }
}

// Distinct sentinel for parse failure. Never null, never a parsed value.
export const PARSE_FAILED = Object.freeze({ parseFailed: true });

export function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function hasOwn(obj, key) {
  return isObject(obj) && Object.prototype.hasOwnProperty.call(obj, key);
}

// Control characters (including CR, LF, TAB), DEL, C1, bidi, zero width, and line separators.
export function isUnsafeCode(c) {
  // TAB, LF, CR are normal in extracted text.
  if (c === 0x09 || c === 0x0a || c === 0x0d) return false;
  if (c < 0x20) return true;
  if (c >= 0x7f && c <= 0x9f) return true;
  // Bidi, zero width, and invisible characters are NOT rejected here: they are
  // exactly what check 4 (hidden text hazards) reports as findings.
  return false;
}

export function hasUnsafeChars(text) {
  for (let i = 0; i < text.length; i++) {
    if (isUnsafeCode(text.charCodeAt(i))) return true;
  }
  return false;
}

// Output only: characters that can forge, break, or visually reorder a printed report line.
// Input validation (isUnsafeCode) is unchanged, so LF stays legal in markdown and hidden
// characters are still detected by the hidden text check.
export function isOutputUnsafeCode(c) {
  if (c < 0x20) return true; // includes TAB, LF, CR
  if (c >= 0x7f && c <= 0x9f) return true;
  if (c === 0x00ad || c === 0x061c) return true;
  if (c >= 0x200b && c <= 0x200f) return true;
  if (c === 0x2028 || c === 0x2029) return true;
  if (c >= 0x202a && c <= 0x202e) return true;
  if (c >= 0x2060 && c <= 0x206f) return true;
  if (c === 0xfeff) return true;
  // Also escape every invisible character the hidden text check flags, including
  // astral plane tag characters (U+E0000 to U+E007F).
  if (c === 0x034f || c === 0x180e) return true;
  if (c >= 0xfe00 && c <= 0xfe0f) return true;
  if (c >= 0xe0000 && c <= 0xe007f) return true;
  return false;
}

// Make any text safe to print on a terminal or in JSON output.
export function clean(value) {
  const text = String(value ?? "");
  // Iterate by Unicode code point so astral characters are seen whole.
  // Safe runs are copied by slice, which keeps large outputs linear and cheap.
  let out = "";
  let runStart = 0;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.codePointAt(i);
    const w = c > 0xffff ? 2 : 1;
    if (isOutputUnsafeCode(c)) {
      if (i > runStart) out += text.slice(runStart, i);
      out += c > 0xffff ? "\\u{" + c.toString(16) + "}" : "\\u" + c.toString(16).padStart(4, "0");
      runStart = i + w;
    }
    i += w;
  }
  if (runStart === 0) return text;
  if (runStart < n) out += text.slice(runStart, n);
  return out;
}

export function nestingTooDeep(text, maxDepth = MAX_JSON_DEPTH) {
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) {
      if (esc) esc = false;
      else if (c === 92) esc = true;
      else if (c === 34) inStr = false;
      continue;
    }
    if (c === 34) inStr = true;
    else if (c === 123 || c === 91) {
      depth++;
      if (depth > maxDepth) return true;
    } else if (c === 125 || c === 93) {
      if (depth > 0) depth--;
    }
  }
  return false;
}

function decodeJsonString(raw) {
  try {
    return JSON.parse('"' + raw + '"');
  } catch {
    return raw;
  }
}

export function hasDuplicateKeys(text) {
  const stack = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      let j = i + 1;
      let esc = false;
      while (j < n) {
        const d = text.charCodeAt(j);
        if (esc) esc = false;
        else if (d === 92) esc = true;
        else if (d === 34) break;
        j++;
      }
      const raw = text.slice(i + 1, j);
      let k = j + 1;
      while (k < n && (text.charCodeAt(k) === 32 || text.charCodeAt(k) === 9 || text.charCodeAt(k) === 10 || text.charCodeAt(k) === 13)) k++;
      if (text.charCodeAt(k) === 58 && stack.length && stack[stack.length - 1].kind === "object") {
        const key = decodeJsonString(raw);
        const keys = stack[stack.length - 1].keys;
        if (keys.has(key)) return true;
        keys.add(key);
      }
      i = j + 1;
      continue;
    }
    if (c === 123) stack.push({ kind: "object", keys: new Set() });
    else if (c === 91) stack.push({ kind: "array" });
    else if (c === 125 || c === 93) stack.pop();
    i++;
  }
  return false;
}

// Walk a parsed value. Reject pollution keys, over-long strings, unsafe characters,
// oversized arrays and objects. Rebuild objects with a null prototype.
export function guardValue(value, depth = 0) {
  if (depth > MAX_JSON_DEPTH) {
    throw new InputError("VUR010", "JSON nesting is deeper than " + MAX_JSON_DEPTH);
  }
  if (typeof value === "string") {
    if (value.length > MAX_STRING_CHARS) {
      throw new InputError("VUR010", "string is longer than " + MAX_STRING_CHARS + " characters");
    }
    if (hasUnsafeChars(value)) {
      throw new InputError("VUR011", "string contains control or DEL characters");
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new InputError("VUR001", "number is not finite");
    return value;
  }
  if (value === null || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    if (value.length > MAX_ARRAY_ITEMS) {
      throw new InputError("VUR010", "array has more than " + MAX_ARRAY_ITEMS + " items");
    }
    const out = [];
    for (let i = 0; i < value.length; i++) out.push(guardValue(value[i], depth + 1));
    return out;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value);
    if (keys.length > MAX_OBJECT_KEYS) {
      throw new InputError("VUR010", "object has more than " + MAX_OBJECT_KEYS + " keys");
    }
    const out = Object.create(null);
    for (const key of keys) {
      if (POLLUTION_KEYS.has(key)) {
        throw new InputError("VUR008", "prototype pollution key rejected");
      }
      if (key.length > MAX_KEY_CHARS) {
        throw new InputError("VUR010", "object key is longer than " + MAX_KEY_CHARS + " characters");
      }
      if (hasUnsafeChars(key)) {
        throw new InputError("VUR011", "object key contains control or DEL characters");
      }
      Object.defineProperty(out, key, {
        value: guardValue(value[key], depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  throw new InputError("VUR001", "unsupported JSON value");
}

// Parse one JSON document. Returns { ok: true, value } or { ok: false, code, message }.
// A parsed JSON null is rejected with its own code, distinct from a parse failure.
export function parseJsonStrict(text) {
  if (typeof text !== "string") return { ok: false, code: "VUR001", message: "input is not text" };
  if (text.trim() === "") return { ok: false, code: "VUR001", message: "input is empty" };
  if (text.charCodeAt(0) === 0xfeff) return { ok: false, code: "VUR001", message: "byte order mark is not allowed" };
  if (nestingTooDeep(text)) return { ok: false, code: "VUR010", message: "JSON nesting is deeper than " + MAX_JSON_DEPTH };
  if (hasDuplicateKeys(text)) return { ok: false, code: "VUR009", message: "duplicate JSON key hides an earlier value" };
  let parsed = PARSE_FAILED;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = PARSE_FAILED;
  }
  if (parsed === PARSE_FAILED) return { ok: false, code: "VUR001", message: "input is not valid JSON" };
  if (parsed === null) return { ok: false, code: "VUR002", message: "JSON null is not a snapshot" };
  try {
    const guarded = guardValue(parsed, 0);
    return { ok: true, value: guarded };
  } catch (err) {
    if (err instanceof InputError) return { ok: false, code: err.code, message: err.message };
    return { ok: false, code: "VUR001", message: "input could not be checked" };
  }
}

function hasDotDot(input) {
  return String(input).split(/[\\/]/).some((p) => p === "..");
}

function checkPathText(target) {
  if (typeof target !== "string" || target.trim() === "") throw new InputError("VUR020", "path must be a non-empty string");
  if (target.length > 4096) throw new InputError("VUR020", "path is too long");
  if (hasUnsafeChars(target)) throw new InputError("VUR020", "path contains control or DEL characters");
  if (target.startsWith("-")) throw new InputError("VUR020", "path looks like an option");
  if (hasDotDot(target)) throw new InputError("VUR020", "path traversal is rejected");
}

function insideRoot(rootReal, candidateReal) {
  const rel = path.relative(rootReal, candidateReal);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

// Read one regular file with lstat and fstat checks. Rejects symlinks, hardlinks,
// FIFOs, devices, sockets, unreadable files, and files over the byte cap.
export function readRegularFile(full, maxBytes) {
  let lst;
  try {
    lst = fs.lstatSync(full);
  } catch {
    throw new InputError("VUR021", "file cannot be read");
  }
  if (lst.isSymbolicLink()) throw new InputError("VUR022", "symlinks are rejected");
  if (!lst.isFile()) throw new InputError("VUR023", "path is not a regular file");
  if (lst.nlink > 1) throw new InputError("VUR024", "hardlinks are rejected");
  if (lst.size > maxBytes) throw new InputError("VUR010", "file is larger than " + maxBytes + " bytes");
  let fd;
  try {
    fd = fs.openSync(full, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  } catch (err) {
    const code = err && err.code ? err.code : "";
    if (code === "ELOOP") throw new InputError("VUR022", "symlinks are rejected");
    throw new InputError("VUR021", "file cannot be read");
  }
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) throw new InputError("VUR023", "path is not a regular file");
    if (fst.nlink > 1) throw new InputError("VUR024", "hardlinks are rejected");
    if (fst.size > maxBytes) throw new InputError("VUR010", "file is larger than " + maxBytes + " bytes");
    const buf = Buffer.alloc(fst.size + 1);
    let total = 0;
    while (total < buf.length) {
      const n = fs.readSync(fd, buf, total, buf.length - total, total);
      if (n === 0) break;
      total += n;
    }
    if (total > maxBytes) throw new InputError("VUR010", "file is larger than " + maxBytes + " bytes");
    const data = buf.subarray(0, total);
    if (data.includes(0)) throw new InputError("VUR001", "file contains a NUL byte");
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(data);
    } catch {
      throw new InputError("VUR001", "file is not valid UTF-8");
    }
    return text;
  } finally {
    fs.closeSync(fd);
  }
}

const SCAN_EXT = new Set([".json"]);

function walkDir(dirReal, rootReal, depth, state) {
  if (depth > MAX_DIR_DEPTH) throw new InputError("VUR010", "directory nesting is deeper than " + MAX_DIR_DEPTH);
  let entries;
  try {
    entries = fs.readdirSync(dirReal, { withFileTypes: true });
  } catch {
    throw new InputError("VUR021", "directory cannot be read");
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const ent of entries) {
    const full = path.join(dirReal, ent.name);
    if (hasUnsafeChars(ent.name)) throw new InputError("VUR011", "file name contains control or DEL characters");
    let st;
    try {
      st = fs.lstatSync(full);
    } catch {
      throw new InputError("VUR021", "directory entry cannot be read");
    }
    if (st.isSymbolicLink()) throw new InputError("VUR022", "symlinks are rejected");
    let real;
    try {
      real = fs.realpathSync(full);
    } catch {
      throw new InputError("VUR021", "directory entry cannot be resolved");
    }
    if (!insideRoot(rootReal, real)) throw new InputError("VUR020", "directory entry escapes the scan root");
    if (st.isDirectory()) {
      walkDir(real, rootReal, depth + 1, state);
      continue;
    }
    if (!st.isFile()) throw new InputError("VUR023", "directory contains a non regular file");
    if (st.nlink > 1) throw new InputError("VUR024", "hardlinks are rejected");
    const ext = path.extname(ent.name).toLowerCase();
    if (!SCAN_EXT.has(ext)) throw new InputError("VUR025", "directory contains a file that is not a .json reading");
    state.count += 1;
    if (state.count > MAX_DIR_FILES) throw new InputError("VUR010", "directory has more than " + MAX_DIR_FILES + " files");
    if (st.size > MAX_DIR_FILE_BYTES) throw new InputError("VUR010", "directory file is larger than " + MAX_DIR_FILE_BYTES + " bytes");
    state.files.push({ full: real, rel: path.relative(rootReal, real), text_kind: ext !== ".json" });
  }
}

// Load a file or directory path. Returns a list of { rel, text, jsonl }.
// rootDir defaults to the current working directory; the resolved path must stay inside it.
export function loadPath(target, rootDir = process.cwd()) {
  checkPathText(target);
  let rootReal;
  try {
    rootReal = fs.realpathSync(path.resolve(rootDir));
  } catch {
    throw new InputError("VUR021", "root directory cannot be resolved");
  }
  const candidate = path.resolve(rootReal, target);
  if (!insideRoot(rootReal, candidate)) throw new InputError("VUR020", "path escapes the allowed root");
  let st;
  try {
    st = fs.lstatSync(candidate);
  } catch {
    throw new InputError("VUR021", "path does not exist or cannot be read");
  }
  if (st.isSymbolicLink()) throw new InputError("VUR022", "symlinks are rejected");
  let real;
  try {
    real = fs.realpathSync(candidate);
  } catch {
    throw new InputError("VUR021", "path cannot be resolved");
  }
  if (!insideRoot(rootReal, real)) throw new InputError("VUR020", "resolved path escapes the allowed root");
  if (st.isDirectory()) {
    const state = { count: 0, files: [] };
    walkDir(real, real, 0, state);
    if (state.files.length === 0) throw new InputError("VUR021", "directory has no JSON files");
    return state.files.map((f) => ({ rel: f.rel, text_kind: f.text_kind, text: readRegularFile(f.full, MAX_DIR_FILE_BYTES) }));
  }
  if (!st.isFile()) throw new InputError("VUR023", "path is not a regular file or directory");
  if (st.nlink > 1) throw new InputError("VUR024", "hardlinks are rejected");
  const ext = path.extname(real).toLowerCase();
  if (!SCAN_EXT.has(ext)) throw new InputError("VUR025", "file is not a .json reading");
  return [{ rel: path.basename(real), text_kind: ext !== ".json", text: readRegularFile(real, MAX_FILE_BYTES) }];
}

// Split JSONL text into non-empty lines. Blank lines are rejected.
export function splitJsonl(text) {
  const lines = text.split("\n");
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  if (lines.length === 0) throw new InputError("VUR001", "JSONL input is empty");
  if (lines.length > MAX_JSONL_LINES) throw new InputError("VUR010", "JSONL has more than " + MAX_JSONL_LINES + " lines");
  return lines.map((line, idx) => {
    const body = line.endsWith("\r") ? line.slice(0, -1) : line;
    if (body.trim() === "") throw new InputError("VUR001", "JSONL line " + (idx + 1) + " is blank");
    return { line: idx + 1, text: body };
  });
}
