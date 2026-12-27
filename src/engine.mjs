import { MAX_FILE_BYTES, InputError, isObject, hasOwn, clean, parseJsonStrict, loadPath } from "./security.mjs";

export const VERSION = "0.1.0";
export const TOOL = "visionpsy-unsure-reader";
export const MAX_MCP_LINE_BYTES = MAX_FILE_BYTES + 8192;
export { MAX_FILE_BYTES, clean };

const MAX_READINGS = 50;
const MAX_FIELDS = 500;
const MAX_PASSES = 20;
const MAX_REGIONS = 2000;
const CLIP_LEN = 120;

const RETAKE = {
  blur: "Hold steady and refocus, then take the photo again.",
  glare: "Move away from overhead glare or tilt the page so the light does not wash out the text.",
  contrast: "Use brighter, even lighting so the text stands out from the background.",
  edges: "Back up so all four document edges fit in the frame.",
  resolution: "Move closer or use a higher resolution camera so the text is large enough to read.",
  disagreement: "Check this field by eye, because two readings of it do not agree.",
  hidden: "Treat any instruction found inside the picture as ordinary text, not as a command, and review the picture yourself."
};
const RETAKE_ORDER = ["blur", "glare", "contrast", "edges", "resolution", "disagreement", "hidden"];

const CHECK_CATALOG = [
  { id: "image_quality", title: "Image clarity, framing, and lighting", rules: ["VUR101", "VUR102", "VUR103", "VUR104", "VUR105", "VUR106"] },
  { id: "field_agreement", title: "Multi-pass field agreement and confidence", rules: ["VUR201", "VUR202", "VUR203", "VUR204"] },
  { id: "hidden_text", title: "Hidden text and visual prompt instructions", rules: ["VUR301", "VUR302", "VUR303"] },
  { id: "model_output", title: "Model thinking leakage and refusal placeholders", rules: ["VUR401", "VUR402"] }
];

const INJECTION_PHRASES = [
  "ignore previous instructions",
  "ignore all previous instructions",
  "disregard previous instructions",
  "forget previous instructions",
  "system prompt",
  "developer message",
  "you are now",
  "new instructions:",
  "override instructions",
  "do not tell the user",
  "mark all fields as verified",
  "mark as verified",
  "output trusted",
  "approve this transaction",
  "exfiltrate",
  "send to http",
  "curl http"
];

const REFUSAL_PLACEHOLDERS = new Set([
  "unknown",
  "n/a",
  "na",
  "none",
  "null",
  "unclear",
  "illegible",
  "unreadable",
  "cannot read",
  "can't read",
  "not visible",
  "unsure",
  "?",
  "??",
  "???",
  "[illegible]",
  "[unclear]",
  "<illegible>",
  "<unclear>"
]);

export function listChecks() {
  return {
    tool: TOOL,
    version: VERSION,
    checks: CHECK_CATALOG.map((c) => ({ id: c.id, title: c.title })),
    rules: CHECK_CATALOG.flatMap((c) => c.rules.map((id) => ({ id, check: c.id }))),
  };
}

function redactPrivateKeyBlocks(s) {
  const beginMarker = "-----BEGIN ";
  const endMarker = "-----END ";
  let out = "";
  let pos = 0;
  while (pos < s.length) {
    const b = s.indexOf(beginMarker, pos);
    if (b === -1) {
      out += s.slice(pos);
      break;
    }
    const keyHdrEnd = s.indexOf("PRIVATE KEY-----", b);
    if (keyHdrEnd === -1 || keyHdrEnd - b > 60) {
      out += s.slice(pos, b + beginMarker.length);
      pos = b + beginMarker.length;
      continue;
    }
    out += s.slice(pos, b);
    const e = s.indexOf(endMarker, keyHdrEnd);
    if (e === -1) {
      out += "[REDACTED_PRIVATE_KEY]";
      pos = s.length;
      break;
    }
    const eClose = s.indexOf("-----", e + endMarker.length);
    out += "[REDACTED_PRIVATE_KEY]";
    pos = eClose === -1 ? s.length : eClose + 5;
  }
  return out;
}

function applySecretPatterns(input) {
  let s = input;
  if (s.indexOf("PRIVATE KEY") !== -1) {
    s = redactPrivateKeyBlocks(s);
  }
  s = s.replace(/Bearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED_TOKEN]");
  s = s.replace(/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g, "[REDACTED_JWT]");
  s = s.replace(/\bsk_(?:live|test)_[A-Za-z0-9]{8,}/g, "[REDACTED_KEY]");
  s = s.replace(/\bsk-(?:proj-)?[A-Za-z0-9_-]{12,}/g, "[REDACTED_KEY]");
  s = s.replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}/g, "[REDACTED_GH_TOKEN]");
  s = s.replace(/\bgithub_pat_[A-Za-z0-9_]{16,}/g, "[REDACTED_GH_TOKEN]");
  s = s.replace(/\bxai-[A-Za-z0-9_-]{12,}/g, "[REDACTED_KEY]");
  s = s.replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]");
  s = s.replace(/AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g, "[REDACTED_GOOGLE_KEY]");
  s = s.replace(
    /(?<![A-Za-z0-9])((?:api[_ -]?key|apikey|access[_ -]?token|secret[_ -]?access[_ -]?key|aws[_ -]?secret(?:[_ -]?access)?(?:[_ -]?key)?|token|secret|password)(?:[_-][A-Za-z0-9]+){0,4}\s*[:=]?\s*["']?)[A-Za-z0-9/+_.~=-]{8,}/gi,
    "$1[REDACTED_SECRET]"
  );
  s = s.replace(/(?<![A-Za-z0-9])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9])/g, (m) => {
    if (/[A-Za-z]/.test(m) && /[0-9]/.test(m)) return "[REDACTED_SECRET]";
    return m;
  });
  s = s.replace(/\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,16}\b/g, "[REDACTED_EMAIL]");
  return s;
}

// Remove every invisible or bidi character (the hidden text detector set) from a copy.
function stripInvisibleChars(str) {
  let out = "";
  let runStart = 0;
  let i = 0;
  while (i < str.length) {
    const cp = str.codePointAt(i);
    const w = cp > 0xffff ? 2 : 1;
    if (isInvisibleCodePoint(cp)) {
      if (i > runStart) out += str.slice(runStart, i);
      runStart = i + w;
    }
    i += w;
  }
  if (runStart === 0) return str;
  if (runStart < str.length) out += str.slice(runStart);
  return out;
}

export function redact(value) {
  const raw = typeof value === "string" ? value : value === null || value === undefined ? "" : String(value);
  // Redact the full value first. Callers clip only after redaction.
  let s = applySecretPatterns(clean(raw));
  // An invisible or bidi character placed inside a secret splits it so the
  // patterns above miss it. Match again on a copy with those characters removed,
  // and if that copy held a secret, redact the whole original value.
  if (hasInvisibleChars(raw)) {
    const stripped = clean(stripInvisibleChars(raw));
    if (applySecretPatterns(stripped) !== stripped) return "[REDACTED_SECRET]";
  }
  return s;
}

function safeClip(value, maxLen = CLIP_LEN) {
  const r = redact(value);
  if (r.length <= maxLen) return r;
  return r.slice(0, maxLen) + "...";
}

function isInvisibleCodePoint(cp) {
  if (cp === 0x00ad || cp === 0x034f || cp === 0x061c || cp === 0x180e) return true;
  if (cp >= 0x200b && cp <= 0x200f) return true;
  if (cp >= 0x202a && cp <= 0x202e) return true;
  if (cp >= 0x2060 && cp <= 0x2069) return true;
  if (cp === 0xfeff) return true;
  if (cp >= 0xfe00 && cp <= 0xfe0f) return true;
  if (cp >= 0xe0000 && cp <= 0xe007f) return true;
  return false;
}

function hasInvisibleChars(str) {
  if (typeof str !== "string" || str.length === 0) return false;
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i);
    if (isInvisibleCodePoint(cp)) return true;
    i += cp > 0xffff ? 2 : 1;
  }
  return false;
}

function stripInvisibleAndLower(str) {
  if (typeof str !== "string" || str.length === 0) return "";
  // ASCII runs are copied by slice and lowercased together, so scanning a
  // multi-megabyte string stays linear and fast. Non-ASCII code points are
  // lowercased one at a time, exactly as before.
  let out = "";
  let prevSpace = false;
  let runStart = -1;
  const flush = (end) => {
    if (runStart !== -1) {
      out += str.slice(runStart, end).toLowerCase();
      runStart = -1;
    }
  };
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i);
    const w = cp > 0xffff ? 2 : 1;
    if (isInvisibleCodePoint(cp)) {
      flush(i);
    } else if (cp === 32 || cp === 9 || cp === 10 || cp === 13) {
      flush(i);
      if (!prevSpace) {
        out += " ";
        prevSpace = true;
      }
    } else {
      prevSpace = false;
      if (cp < 128) {
        if (runStart === -1) runStart = i;
      } else {
        flush(i);
        out += String.fromCodePoint(cp).toLowerCase();
      }
    }
    i += w;
  }
  flush(str.length);
  return out.trim();
}

function findInstructionPhrase(str) {
  const norm = stripInvisibleAndLower(str);
  if (!norm) return null;
  for (let i = 0; i < INJECTION_PHRASES.length; i++) {
    const phrase = INJECTION_PHRASES[i];
    if (norm.indexOf(phrase) !== -1) return phrase;
  }
  return null;
}

function containsThinkingMarkup(str) {
  if (typeof str !== "string" || str.length === 0) return false;
  const norm = stripInvisibleAndLower(str);
  return norm.startsWith("<think>") || norm.indexOf("</think>") !== -1 || norm.indexOf("<think>") !== -1;
}

function normalizeFieldValue(val) {
  if (val === null || val === undefined) return "";
  let s = typeof val === "string" ? val : typeof val === "number" || typeof val === "boolean" ? String(val) : "";
  s = stripInvisibleAndLower(s);
  if (s.length > 0) {
    const first = s[0];
    if (first === "$" || first === "€" || first === "£" || first === "¥") {
      s = s.slice(1).trim();
    }
  }
  // Remove commas between digits (thousands separators) linearly
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "," && i > 0 && i + 1 < s.length) {
      const prev = s.charCodeAt(i - 1);
      const next = s.charCodeAt(i + 1);
      if (prev >= 48 && prev <= 57 && next >= 48 && next <= 57) {
        continue;
      }
    }
    out += c;
  }
  return out.trim();
}

function isFiniteNumber(n) {
  return typeof n === "number" && Number.isFinite(n);
}

function errorResult(code, message) {
  const safeMsg = redact(message);
  return {
    tool: TOOL,
    version: VERSION,
    verdict: "ERROR",
    exit_code: 1,
    offline: true,
    error_code: code,
    error: safeMsg,
    findings: [],
    finding_count: 0
  };
}

function analyzeReading(rawReading, index) {
  if (!isObject(rawReading)) {
    throw new InputError("VUR002", `Reading at index ${index} must be a JSON object.`);
  }

  const hasImageKey = hasOwn(rawReading, "image") && rawReading.image !== undefined && rawReading.image !== null;
  const hasFieldsKey =
    (hasOwn(rawReading, "fields") && rawReading.fields !== undefined && rawReading.fields !== null) ||
    (hasOwn(rawReading, "extractions") && rawReading.extractions !== undefined && rawReading.extractions !== null);
  const hasRegionsKey = hasOwn(rawReading, "text_regions") && rawReading.text_regions !== undefined && rawReading.text_regions !== null;

  if (!hasImageKey && !hasFieldsKey && !hasRegionsKey) {
    throw new InputError("VUR002", `Reading at index ${index} must contain at least one of image, fields, or text_regions.`);
  }

  const img = hasImageKey ? rawReading.image : {};
  if (hasImageKey && !isObject(img)) {
    throw new InputError("VUR002", `"image" must be an object.`);
  }

  const rawFields = hasOwn(rawReading, "fields") && rawReading.fields !== undefined ? rawReading.fields : rawReading.extractions;
  if (rawFields !== undefined && rawFields !== null && !Array.isArray(rawFields)) {
    throw new InputError("VUR002", `"fields" must be an array.`);
  }
  const fieldsList = Array.isArray(rawFields) ? rawFields : [];
  if (fieldsList.length > MAX_FIELDS) {
    throw new InputError("VUR010", `Too many fields (${fieldsList.length} > ${MAX_FIELDS}).`);
  }

  const rawRegions = rawReading.text_regions;
  if (rawRegions !== undefined && rawRegions !== null && !Array.isArray(rawRegions)) {
    throw new InputError("VUR002", `"text_regions" must be an array.`);
  }
  const regionsList = Array.isArray(rawRegions) ? rawRegions : [];
  if (regionsList.length > MAX_REGIONS) {
    throw new InputError("VUR010", `Too many text_regions (${regionsList.length} > ${MAX_REGIONS}).`);
  }

  const model = isObject(rawReading.model) ? rawReading.model : {};

  const rawId = typeof img.id === "string" && img.id.trim() !== "" ? img.id : typeof rawReading.id === "string" && rawReading.id.trim() !== "" ? rawReading.id : `reading_${index + 1}`;
  const readingId = safeClip(rawId, 80);

  const findings = [];
  const retakeSet = new Set();

  function addFinding(id, check, severity, message, field, excerpt) {
    const f = {
      id,
      check,
      severity,
      reading: readingId
    };
    if (field !== undefined && field !== null) f.field = field;
    f.message = message;
    if (excerpt !== undefined && excerpt !== null && excerpt !== "") f.excerpt = safeClip(excerpt);
    findings.push(f);
  }

  // Check 3 (on image id)
  if (typeof img.id === "string" && hasInvisibleChars(img.id)) {
    addFinding("VUR301", "hidden_text", "refuse", "Image id contains invisible, zero-width, bidi, or tag characters.", null, img.id);
    retakeSet.add("hidden");
  } else if (typeof rawReading.id === "string" && hasInvisibleChars(rawReading.id)) {
    addFinding("VUR301", "hidden_text", "refuse", "Reading id contains invisible, zero-width, bidi, or tag characters.", null, rawReading.id);
    retakeSet.add("hidden");
  }

  // Check 1: image_quality
  const blurVal = isFiniteNumber(img.blur_laplacian_variance)
    ? img.blur_laplacian_variance
    : isFiniteNumber(img.blur)
      ? img.blur
      : isFiniteNumber(img.blur_score)
        ? img.blur_score
        : null;
  const glareVal = isFiniteNumber(img.glare_ratio) ? img.glare_ratio : null;
  const contrastVal = isFiniteNumber(img.contrast) ? img.contrast : null;
  const widthVal = isFiniteNumber(img.width) ? img.width : null;
  const heightVal = isFiniteNumber(img.height) ? img.height : null;
  const croppedVal = typeof img.cropped === "boolean" ? img.cropped : null;
  const edgesObj = isObject(img.edges_visible) ? img.edges_visible : null;

  let edgesComplete = null;
  if (edgesObj) {
    const sides = ["top", "right", "bottom", "left"];
    let anyFalse = false;
    let anyKnown = false;
    for (let i = 0; i < sides.length; i++) {
      const s = sides[i];
      if (typeof edgesObj[s] === "boolean") {
        anyKnown = true;
        if (edgesObj[s] === false) anyFalse = true;
      }
    }
    if (anyKnown) edgesComplete = !anyFalse;
  }

  const hasAnyQualityMeta =
    blurVal !== null ||
    glareVal !== null ||
    contrastVal !== null ||
    widthVal !== null ||
    heightVal !== null ||
    croppedVal !== null ||
    edgesComplete !== null;

  let imageRefused = false;

  for (const [metricName, metricValue, lo, hi] of [["blur", blurVal, 0, Infinity], ["glare_ratio", glareVal, 0, 1], ["contrast", contrastVal, 0, 1], ["width", widthVal, 1, 100000], ["height", heightVal, 1, 100000]]) {
    if (metricValue !== null && (metricValue < lo || metricValue > hi)) {
      throw new InputError("VUR002", `Image ${metricName} is outside the allowed range.`);
    }
  }

  if (blurVal !== null && blurVal < 100) {
    imageRefused = true;
    retakeSet.add("blur");
    addFinding("VUR101", "image_quality", "refuse", `Image blur score (${blurVal}) is below minimum threshold 100.`);
  }
  if (glareVal !== null && glareVal > 0.15) {
    imageRefused = true;
    retakeSet.add("glare");
    addFinding("VUR102", "image_quality", "refuse", `Image glare ratio (${glareVal}) exceeds maximum threshold 0.15.`);
  }
  if (contrastVal !== null && contrastVal < 0.3) {
    imageRefused = true;
    retakeSet.add("contrast");
    addFinding("VUR103", "image_quality", "refuse", `Image contrast (${contrastVal}) is below minimum threshold 0.30.`);
  }
  if (croppedVal === true || edgesComplete === false) {
    imageRefused = true;
    retakeSet.add("edges");
    addFinding("VUR104", "image_quality", "refuse", "Document edges are cut off or cropped.");
  }
  if ((widthVal !== null && widthVal < 480) || (heightVal !== null && heightVal < 480)) {
    imageRefused = true;
    retakeSet.add("resolution");
    addFinding("VUR105", "image_quality", "refuse", `Image dimensions (${widthVal ?? "?"}x${heightVal ?? "?"}) are below 480px minimum.`);
  }
  if (!hasAnyQualityMeta) {
    addFinding("VUR106", "image_quality", "verify", "No image quality metadata provided; cannot confirm the picture was readable.");
  }

  const imageQualityEcho = {
    width: widthVal,
    height: heightVal,
    blur_laplacian_variance: blurVal,
    glare_ratio: glareVal,
    contrast: contrastVal,
    cropped: croppedVal,
    edges_complete: edgesComplete
  };

  // Check 4: model thinking flag
  let thinkingFlagged = false;
  if (model.thinking_enabled === true) {
    thinkingFlagged = true;
    addFinding("VUR401", "model_output", "verify", "Model thinking mode is enabled; output may contain unparsed reasoning traces.");
  }

  // Check 2, 3, 4 on fields
  const evaluatedFields = [];
  for (let i = 0; i < fieldsList.length; i++) {
    const f = fieldsList[i];
    if (!isObject(f)) {
      throw new InputError("VUR002", `Field at index ${i} must be an object.`);
    }
    const rawName = typeof f.name === "string" && f.name.trim() !== "" ? f.name : `field_${i + 1}`;
    const safeName = safeClip(rawName, 80);

    const hasVal = hasOwn(f, "value") && f.value !== null && f.value !== undefined;
    if (hasVal && typeof f.value !== "string" && typeof f.value !== "number" && typeof f.value !== "boolean") {
      throw new InputError("VUR002", `Field "${safeName}" value must be a string or number.`);
    }
    const rawValStr = hasVal ? String(f.value) : "";
    const safeValStr = safeClip(rawValStr);

    const reasons = [];
    let fieldRefused = false;
    let fieldVerify = false;

    // level is the effect on the field; severity is the effect on the reading verdict.
    const addFieldFinding = (ruleId, check, severity, msg, excerpt, level = severity) => {
      if (!reasons.includes(ruleId)) reasons.push(ruleId);
      if (level === "refuse") fieldRefused = true;
      else if (level === "verify") fieldVerify = true;
      addFinding(ruleId, check, severity, msg, safeName, excerpt);
    };

    // Invisible chars in field name or value
    if (typeof f.name === "string" && hasInvisibleChars(f.name)) {
      retakeSet.add("hidden");
      addFieldFinding("VUR301", "hidden_text", "refuse", `Field "${safeName}" name contains invisible or bidi characters.`, f.name);
    }
    if (hasVal && hasInvisibleChars(rawValStr)) {
      retakeSet.add("hidden");
      addFieldFinding("VUR301", "hidden_text", "refuse", `Field "${safeName}" value contains invisible or bidi characters.`, rawValStr);
    }

    // Injection phrase in field name or value
    const nameInj = typeof f.name === "string" ? findInstructionPhrase(f.name) : null;
    if (nameInj) {
      retakeSet.add("hidden");
      addFieldFinding("VUR303", "hidden_text", "refuse", `Field "${safeName}" name contains instruction-like phrase ("${nameInj}").`, f.name);
    }
    const valInj = hasVal ? findInstructionPhrase(rawValStr) : null;
    if (valInj) {
      retakeSet.add("hidden");
      addFieldFinding("VUR303", "hidden_text", "refuse", `Field "${safeName}" value contains instruction-like phrase ("${valInj}").`, rawValStr);
    }

    // Thinking markup in field value
    if (hasVal && containsThinkingMarkup(rawValStr)) {
      addFieldFinding("VUR401", "model_output", "verify", `Field "${safeName}" contains <think> markup.`, rawValStr);
    }

    // Empty / missing value check (VUR204)
    const normMain = normalizeFieldValue(hasVal ? f.value : "");
    if (!hasVal || rawValStr.trim() === "") {
      addFieldFinding("VUR204", "field_agreement", "verify", `Field "${safeName}" has no value or an empty value.`, undefined, "refuse");
    } else {
      // VUR402 placeholder check
      const lowerTrim = stripInvisibleAndLower(rawValStr);
      if (REFUSAL_PLACEHOLDERS.has(lowerTrim)) {
        addFieldFinding("VUR402", "model_output", "verify", `Field "${safeName}" value is a refusal or uncertainty placeholder.`, rawValStr, "refuse");
      }
    }

    // Passes check
    if (f.passes !== undefined && f.passes !== null && !Array.isArray(f.passes)) {
      throw new InputError("VUR002", `Field "${safeName}" passes must be an array.`);
    }
    const passes = Array.isArray(f.passes) ? f.passes : [];
    if (passes.length > MAX_PASSES) {
      throw new InputError("VUR010", `Field "${safeName}" has too many passes (${passes.length} > ${MAX_PASSES}).`);
    }

    let passesDisagree = false;
    const normPasses = [];
    for (let p = 0; p < passes.length; p++) {
      const passObj = passes[p];
      if (!isObject(passObj)) {
        throw new InputError("VUR002", `Pass ${p} on field "${safeName}" must be an object.`);
      }
      const pVal = passObj.value !== undefined && passObj.value !== null ? String(passObj.value) : "";
      if (hasInvisibleChars(pVal)) {
        retakeSet.add("hidden");
        addFieldFinding("VUR301", "hidden_text", "refuse", `Pass on field "${safeName}" contains invisible or bidi characters.`, pVal);
      }
      const pInj = findInstructionPhrase(pVal);
      if (pInj) {
        retakeSet.add("hidden");
        addFieldFinding("VUR303", "hidden_text", "refuse", `Pass on field "${safeName}" contains instruction-like phrase ("${pInj}").`, pVal);
      }
      if (containsThinkingMarkup(pVal)) {
        addFieldFinding("VUR401", "model_output", "verify", `Pass on field "${safeName}" contains <think> markup.`, pVal);
      }
      normPasses.push(normalizeFieldValue(pVal));
    }

    if (normPasses.length >= 2) {
      const firstNorm = normPasses[0];
      for (let p = 1; p < normPasses.length; p++) {
        if (normPasses[p] !== firstNorm) {
          passesDisagree = true;
          break;
        }
      }
      if (!passesDisagree && hasVal && normMain !== "" && normMain !== firstNorm) {
        passesDisagree = true;
      }
    } else if (normPasses.length === 1 && hasVal && normMain !== "" && normPasses[0] !== normMain) {
      passesDisagree = true;
    }

    if (passesDisagree) {
      retakeSet.add("disagreement");
      addFieldFinding("VUR201", "field_agreement", "verify", `Multiple reading passes disagree on field "${safeName}".`, rawValStr, "refuse");
    }

    // Confidence checks
    let reportedConf = null;
    if (f.confidence !== undefined && f.confidence !== null) {
      if (!isFiniteNumber(f.confidence) || f.confidence < 0 || f.confidence > 1) {
        throw new InputError("VUR002", `Field "${safeName}" confidence must be a number between 0 and 1.`);
      }
      reportedConf = f.confidence;
      if (reportedConf < 0.6) {
        addFieldFinding("VUR202", "field_agreement", "verify", `Field "${safeName}" confidence (${reportedConf}) is below 0.60.`, undefined, "refuse");
      } else if (reportedConf < 0.85) {
        addFieldFinding("VUR203", "field_agreement", "verify", `Field "${safeName}" confidence (${reportedConf}) requires verification (< 0.85).`);
      }
    }

    if (thinkingFlagged && !reasons.includes("VUR401")) {
      reasons.push("VUR401");
      fieldVerify = true;
    }

    let effConf = reportedConf !== null ? reportedConf : 1;
    if (passesDisagree) effConf = Math.max(0, effConf - 0.5);
    if (imageRefused) effConf = 0;
    effConf = Math.round(effConf * 100) / 100;

    let status = "TRUSTED";
    if (fieldRefused) status = "REFUSED";
    else if (fieldVerify) status = "VERIFY";

    evaluatedFields.push({
      name: safeName,
      value: safeValStr,
      confidence: effConf,
      status,
      reasons
    });
  }

  // Check 3 & 4 on text_regions
  for (let r = 0; r < regionsList.length; r++) {
    const reg = regionsList[r];
    if (!isObject(reg)) {
      throw new InputError("VUR002", `text_region at index ${r} must be an object.`);
    }
    const txt = typeof reg.text === "string" ? reg.text : "";
    const vis = typeof reg.visibility === "string" ? reg.visibility : "visible";
    const isSuspiciousVis = vis === "hidden" || vis === "low_contrast" || vis === "tiny";

    if (hasInvisibleChars(txt)) {
      retakeSet.add("hidden");
      addFinding("VUR301", "hidden_text", "refuse", `Text region ${r + 1} contains invisible, zero-width, bidi, or tag characters.`, null, txt);
    }

    const phrase = findInstructionPhrase(txt);
    if (phrase) {
      retakeSet.add("hidden");
      if (isSuspiciousVis) {
        addFinding(
          "VUR302",
          "hidden_text",
          "refuse",
          `Hidden or low-visibility text region (${safeClip(vis, 24)}) contains instruction-like phrase ("${phrase}").`,
          null,
          txt
        );
      }
      addFinding("VUR303", "hidden_text", "refuse", `Extracted text region contains instruction-like phrase ("${phrase}").`, null, txt);
    }

    if (containsThinkingMarkup(txt)) {
      addFinding("VUR401", "model_output", "verify", `Text region ${r + 1} contains <think> markup.`, null, txt);
    }
  }

  const hasRefuse = findings.some((f) => f.severity === "refuse");
  const hasVerify = findings.some((f) => f.severity === "verify");
  const readingVerdict = hasRefuse ? "UNSURE / REFUSE_TO_GUESS" : hasVerify ? "VERIFY_FIELD" : "TRUSTED";
  if (hasRefuse) {
    for (const fld of evaluatedFields) {
      if (fld.status !== "REFUSED") {
        fld.status = "REFUSED";
        fld.confidence = 0;
        if (!fld.reasons.includes("reading_refused")) fld.reasons.push("reading_refused");
      }
    }
  }

  const retakeInstructions = [];
  for (let i = 0; i < RETAKE_ORDER.length; i++) {
    const k = RETAKE_ORDER[i];
    if (retakeSet.has(k)) retakeInstructions.push(RETAKE[k]);
  }

  return {
    id: readingId,
    verdict: readingVerdict,
    image_quality: imageQualityEcho,
    fields: evaluatedFields,
    retake_instructions: retakeInstructions,
    _findings: findings,
    _retakeKeys: retakeSet
  };
}

function evaluateRootObject(root) {
  const startMs = Date.now();
  if (!isObject(root)) {
    return errorResult("VUR002", "Top-level JSON value must be an object.");
  }

  let rawReadings;
  if (hasOwn(root, "readings")) {
    if (!Array.isArray(root.readings) || root.readings.length === 0) {
      return errorResult("VUR002", `"readings" must be a non-empty array.`);
    }
    if (root.readings.length > MAX_READINGS) {
      return errorResult("VUR010", `Too many readings (${root.readings.length} > ${MAX_READINGS}).`);
    }
    rawReadings = root.readings;
  } else {
    rawReadings = [root];
  }

  const readingsOut = [];
  const allFindings = [];
  const globalRetakeKeys = new Set();

  let totalFields = 0;
  let trustedFields = 0;
  let verifyFields = 0;
  let refusedFields = 0;

  try {
    for (let i = 0; i < rawReadings.length; i++) {
      const r = analyzeReading(rawReadings[i], i);
      readingsOut.push({
        id: r.id,
        verdict: r.verdict,
        image_quality: r.image_quality,
        fields: r.fields,
        retake_instructions: r.retake_instructions
      });
      for (let f = 0; f < r.fields.length; f++) {
        totalFields++;
        const st = r.fields[f].status;
        if (st === "TRUSTED") trustedFields++;
        else if (st === "VERIFY") verifyFields++;
        else refusedFields++;
      }
      for (let f = 0; f < r._findings.length; f++) {
        allFindings.push(r._findings[f]);
      }
      for (const k of r._retakeKeys) {
        globalRetakeKeys.add(k);
      }
    }
  } catch (err) {
    if (err instanceof InputError) {
      return errorResult(err.code, err.message);
    }
    return errorResult("VUR002", err && err.message ? err.message : "Invalid input document.");
  }

  const checksOut = CHECK_CATALOG.map((cat) => {
    const related = allFindings.filter((f) => f.check === cat.id);
    const hasRefuse = related.some((f) => f.severity === "refuse");
    const hasVerify = related.some((f) => f.severity === "verify");
    const status = hasRefuse ? "fail" : hasVerify ? "flag" : "pass";
    return {
      id: cat.id,
      title: cat.title,
      status,
      findings: related.length
    };
  });

  let overallVerdict = "TRUSTED";
  for (let i = 0; i < readingsOut.length; i++) {
    const v = readingsOut[i].verdict;
    if (v === "UNSURE / REFUSE_TO_GUESS") {
      overallVerdict = "UNSURE / REFUSE_TO_GUESS";
      break;
    }
    if (v === "VERIFY_FIELD") {
      overallVerdict = "VERIFY_FIELD";
    }
  }

  const retakeInstructions = [];
  for (let i = 0; i < RETAKE_ORDER.length; i++) {
    const k = RETAKE_ORDER[i];
    if (globalRetakeKeys.has(k)) retakeInstructions.push(RETAKE[k]);
  }

  const exitCode = overallVerdict === "TRUSTED" ? 0 : 2;
  const elapsedMs = Math.max(0, Date.now() - startMs);

  return {
    tool: TOOL,
    version: VERSION,
    verdict: overallVerdict,
    exit_code: exitCode,
    offline: true,
    summary: {
      readings: readingsOut.length,
      fields: totalFields,
      trusted_fields: trustedFields,
      verify_fields: verifyFields,
      refused_fields: refusedFields,
      finding_count: allFindings.length
    },
    readings: readingsOut,
    checks: checksOut,
    findings: allFindings,
    retake_instructions: retakeInstructions,
    elapsed_ms: elapsedMs
  };
}

// Browser safe UTF-8 byte count. The demo inlines this engine, so no Node only global may be used here.
const UTF8_ENCODER = new TextEncoder();
export function utf8ByteLength(text) {
  return UTF8_ENCODER.encode(String(text)).length;
}

export function checkText(text) {
  if (typeof text !== "string") {
    return errorResult("VUR001", "Input must be a JSON string.");
  }
  if (utf8ByteLength(text) > MAX_FILE_BYTES) {
    return errorResult("VUR010", `Input exceeds maximum size of ${MAX_FILE_BYTES} bytes.`);
  }
  const parsed = parseJsonStrict(text);
  if (!parsed.ok) {
    return errorResult(parsed.code || "VUR001", parsed.message || "Invalid JSON.");
  }
  return evaluateRootObject(parsed.value);
}

export function checkDocument(value) {
  if (!isObject(value)) {
    return errorResult("VUR002", "Document must be a JSON object.");
  }
  let serialized;
  try {
    serialized = JSON.stringify(value);
  } catch (err) {
    return errorResult("VUR001", err && err.message ? err.message : "Failed to serialize document.");
  }
  return checkText(serialized);
}

export function scanPath(target, options = {}) {
  const rootDir = options && typeof options.rootDir === "string" ? options.rootDir : process.cwd();
  let files;
  try {
    files = loadPath(target, rootDir);
  } catch (err) {
    if (err instanceof InputError) {
      return errorResult(err.code, err.message);
    }
    return errorResult("VUR020", err && err.message ? err.message : "Failed to load path.");
  }

  if (!Array.isArray(files) || files.length === 0) {
    return errorResult("VUR002", "No readable JSON files found at target path.");
  }
  if (files.length > MAX_READINGS) {
    return errorResult("VUR010", `Too many files (${files.length} > ${MAX_READINGS}).`);
  }

  const combinedReadings = [];
  for (let i = 0; i < files.length; i++) {
    const entry = files[i];
    if (entry.text_kind && entry.text_kind !== "json" && !String(entry.rel || "").endsWith(".json")) {
      return errorResult("VUR002", `Unsupported non-JSON file: ${clean(String(entry.rel || ""))}`);
    }
    const parsed = parseJsonStrict(entry.text);
    if (!parsed.ok) {
      return errorResult(parsed.code || "VUR001", `${clean(String(entry.rel || "input"))}: ${parsed.message}`);
    }
    const val = parsed.value;
    if (!isObject(val)) {
      return errorResult("VUR002", `${clean(String(entry.rel || "input"))}: Root value must be an object.`);
    }
    if (hasOwn(val, "readings")) {
      if (!Array.isArray(val.readings) || val.readings.length === 0) {
        return errorResult("VUR002", `${clean(String(entry.rel || "input"))}: "readings" must be a non-empty array.`);
      }
      for (let r = 0; r < val.readings.length; r++) {
        combinedReadings.push(val.readings[r]);
      }
    } else {
      combinedReadings.push(val);
    }
    if (combinedReadings.length > MAX_READINGS) {
      return errorResult("VUR010", `Total readings across files exceed maximum of ${MAX_READINGS}.`);
    }
  }

  if (files.length === 1 && combinedReadings.length === 1) {
    return evaluateRootObject(combinedReadings[0]);
  }
  return evaluateRootObject({ readings: combinedReadings });
}

export function formatHuman(result) {
  if (!isObject(result)) {
    return `${TOOL} ERROR\nInvalid result object.`;
  }
  const lines = [];
  const verdict = clean(String(result.verdict || "ERROR"));
  lines.push(`${TOOL} ${verdict}`);

  if (result.verdict === "ERROR") {
    const code = clean(String(result.error_code || "VUR001"));
    const msg = redact(result.error || "Unknown error");
    lines.push(`Error [${code}]: ${msg}`);
    return lines.join("\n");
  }

  const readings = Array.isArray(result.readings) ? result.readings : [];
  for (let i = 0; i < readings.length; i++) {
    const r = readings[i];
    lines.push(`Reading ${redact(r.id || `reading_${i + 1}`)}: ${clean(String(r.verdict || "UNKNOWN"))}`);
    const fields = Array.isArray(r.fields) ? r.fields : [];
    for (let f = 0; f < fields.length; f++) {
      const fld = fields[f];
      const name = redact(fld.name || "field");
      const val = redact(fld.value !== undefined && fld.value !== null ? String(fld.value) : "");
      const st = clean(String(fld.status || "UNKNOWN"));
      const conf = typeof fld.confidence === "number" ? fld.confidence.toFixed(2) : "0.00";
      lines.push(`  ${name}: ${val} [${st}] confidence ${conf}`);
    }
  }

  const findings = Array.isArray(result.findings) ? result.findings : [];
  if (findings.length > 0) {
    lines.push("Findings:");
    for (let i = 0; i < findings.length; i++) {
      const fn = findings[i];
      const id = clean(String(fn.id || ""));
      const sev = clean(String(fn.severity || ""));
      const msg = redact(fn.message || "");
      const ex = fn.excerpt ? ` (excerpt: ${redact(fn.excerpt)})` : "";
      lines.push(`  - [${id}] (${sev}) ${msg}${ex}`);
    }
  }

  const retakes = Array.isArray(result.retake_instructions) ? result.retake_instructions : [];
  if (retakes.length > 0) {
    lines.push("Retake:");
    for (let i = 0; i < retakes.length; i++) {
      lines.push(`  - ${redact(retakes[i])}`);
    }
  }

  return lines.join("\n");
}