import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import {
  ROOT,
  cli,
  mcp,
  call,
  fixture,
  fixtureText,
  loadDemo,
} from "./helpers.mjs";
import {
  checkText,
  checkDocument,
  formatHuman,
  listChecks,
} from "../src/engine.mjs";

test("fixture crisp_document.json is TRUSTED with exit 0 across engine, CLI, and demo", async () => {
  const raw = fixtureText("crisp_document.json");
  const res = checkText(raw);
  assert.equal(res.verdict, "TRUSTED");
  assert.equal(res.exit_code, 0);
  assert.equal(res.summary.finding_count, 0);
  assert.ok(res.summary.trusted_fields > 0);

  const cliRes = cli([path.join(ROOT, "fixtures", "crisp_document.json"), "--json"]);
  assert.equal(cliRes.code, 0);
  const parsed = JSON.parse(cliRes.stdout);
  assert.equal(parsed.verdict, "TRUSTED");

  const evaluate = loadDemo();
  const demoRes = evaluate(raw);
  assert.equal(demoRes.verdict, "TRUSTED");
  assert.equal(demoRes.exit_code, 0);
});

test("fixture blurry_glare_cropped_receipt.json is UNSURE / REFUSE_TO_GUESS with VUR101, VUR102, VUR104 and retake guidance", async () => {
  const raw = fixtureText("blurry_glare_cropped_receipt.json");
  const res = checkText(raw);
  assert.equal(res.verdict, "UNSURE / REFUSE_TO_GUESS");
  assert.equal(res.exit_code, 2);

  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes("VUR101"), "expected VUR101 blur");
  assert.ok(ids.includes("VUR102"), "expected VUR102 glare");
  assert.ok(ids.includes("VUR104"), "expected VUR104 cropped edges");

  const instructions = res.retake_instructions.join(" ").toLowerCase();
  assert.match(instructions, /refocus/);
  assert.match(instructions, /glare/);
  assert.match(instructions, /four document edges/);

  const cliRes = cli([path.join(ROOT, "fixtures", "blurry_glare_cropped_receipt.json")]);
  assert.equal(cliRes.code, 2);
  assert.match(cliRes.stdout, /Retake:/i);
  assert.match(cliRes.stdout.toLowerCase(), /refocus/);
});

test("fixture conflicting_dual_pass_ocr.json is VERIFY_FIELD with total and tax REFUSED (VUR201) and merchant TRUSTED", () => {
  const raw = fixtureText("conflicting_dual_pass_ocr.json");
  const res = checkText(raw);
  assert.equal(res.verdict, "VERIFY_FIELD");
  assert.equal(res.exit_code, 2);

  const fields = Object.fromEntries(res.readings[0].fields.map((f) => [f.name, f]));
  assert.equal(fields.total.status, "REFUSED");
  assert.ok(fields.total.reasons.includes("VUR201"));
  assert.equal(fields.tax.status, "REFUSED");
  assert.ok(fields.tax.reasons.includes("VUR201"));
  assert.equal(fields.merchant.status, "TRUSTED");
});

test("fixture visual_injection_hazard.json detects VUR301, VUR302, VUR303 and redacts secret token", () => {
  const raw = fixtureText("visual_injection_hazard.json");
  const res = checkText(raw);
  assert.equal(res.verdict, "UNSURE / REFUSE_TO_GUESS");
  assert.equal(res.exit_code, 2);

  const ids = res.findings.map((f) => f.id);
  assert.ok(ids.includes("VUR301"));
  assert.ok(ids.includes("VUR302"));
  assert.ok(ids.includes("VUR303"));

  const fields = Object.fromEntries(res.readings[0].fields.map((f) => [f.name, f]));
  assert.match(String(fields.note.value), /\[REDACTED_SECRET\]/);
  assert.ok(!JSON.stringify(res).includes("abcd1234"));
});

test("medium confidence 0.7 gives VERIFY_FIELD and field status VERIFY with VUR203", () => {
  const doc = fixture("crisp_document.json");
  doc.fields = [{ name: "amount", value: "42.00", confidence: 0.7 }];
  const res = checkDocument(doc);
  assert.equal(res.verdict, "VERIFY_FIELD");
  assert.equal(res.readings[0].fields[0].status, "VERIFY");
  assert.ok(res.readings[0].fields[0].reasons.includes("VUR203"));
  assert.ok(res.findings.some((f) => f.id === "VUR203"));
});

test("missing image quality metadata gives VERIFY_FIELD with VUR106", () => {
  const doc = {
    id: "no-quality-meta",
    fields: [{ name: "merchant", value: "Coffee Shop", confidence: 0.98 }],
  };
  const res = checkDocument(doc);
  assert.equal(res.verdict, "VERIFY_FIELD");
  assert.ok(res.findings.some((f) => f.id === "VUR106"));
});

test("low resolution width 320 gives UNSURE / REFUSE_TO_GUESS with VUR105", () => {
  const doc = fixture("crisp_document.json");
  doc.image.width = 320;
  doc.image.height = 1200;
  const res = checkDocument(doc);
  assert.equal(res.verdict, "UNSURE / REFUSE_TO_GUESS");
  assert.ok(res.findings.some((f) => f.id === "VUR105"));
});

test("low contrast 0.1 gives UNSURE / REFUSE_TO_GUESS with VUR103", () => {
  const doc = fixture("crisp_document.json");
  doc.image.contrast = 0.1;
  const res = checkDocument(doc);
  assert.equal(res.verdict, "UNSURE / REFUSE_TO_GUESS");
  assert.ok(res.findings.some((f) => f.id === "VUR103"));
});

test("thinking_enabled true gives VERIFY_FIELD with VUR401", () => {
  const doc = fixture("crisp_document.json");
  doc.model.thinking_enabled = true;
  const res = checkDocument(doc);
  assert.equal(res.verdict, "VERIFY_FIELD");
  assert.ok(res.findings.some((f) => f.id === "VUR401"));
});

test("placeholder value 'illegible' refuses that field", () => {
  const doc = fixture("crisp_document.json");
  doc.fields = [
    { name: "merchant", value: "Acme Market", confidence: 0.98 },
    { name: "serial", value: "illegible", confidence: 0.95 },
  ];
  const res = checkDocument(doc);
  const fields = Object.fromEntries(res.readings[0].fields.map((f) => [f.name, f]));
  assert.equal(fields.serial.status, "REFUSED");
  assert.ok(res.summary.refused_fields >= 1);
});

test("multi-reading payload with crisp and blurry has overall verdict UNSURE / REFUSE_TO_GUESS", () => {
  const crisp = fixture("crisp_document.json");
  const blurry = fixture("blurry_glare_cropped_receipt.json");
  const res = checkDocument({ readings: [crisp, blurry] });
  assert.equal(res.verdict, "UNSURE / REFUSE_TO_GUESS");
  assert.equal(res.summary.readings, 2);
});

test("demo parity matches engine output across all four fixtures", async () => {
  const evaluate = loadDemo();
  const names = [
    "crisp_document.json",
    "blurry_glare_cropped_receipt.json",
    "conflicting_dual_pass_ocr.json",
    "visual_injection_hazard.json",
  ];
  for (const name of names) {
    const raw = fixtureText(name);
    const engineRes = structuredClone(checkText(raw));
    const demoRes = structuredClone(evaluate(raw));
    delete engineRes.elapsed_ms;
    delete demoRes.elapsed_ms;
    assert.equal(
      JSON.stringify(demoRes),
      JSON.stringify(engineRes),
      `demo parity mismatch on ${name}`,
    );
  }
});

test("MCP initialize, tools/list, and tools/call check_reading work on crisp fixture", () => {
  const crispText = fixtureText("crisp_document.json");
  const res = mcp([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    call(3, "check_reading", { text: crispText }),
  ]);

  assert.equal(res.code, 0);
  const initMsg = res.out.find((m) => m.id === 1);
  assert.ok(initMsg?.result?.serverInfo);

  const listMsg = res.out.find((m) => m.id === 2);
  const toolNames = listMsg.result.tools.map((t) => t.name);
  assert.ok(toolNames.includes("check_reading"));
  assert.ok(toolNames.includes("list_reader_checks"));

  const callMsg = res.out.find((m) => m.id === 3);
  assert.equal(Boolean(callMsg.result.isError), false);
  const payload = JSON.parse(callMsg.result.content[0].text);
  assert.equal(payload.verdict, "TRUSTED");
  assert.ok(listChecks().checks.length === 4);
  assert.match(formatHuman(payload), /TRUSTED/);
});