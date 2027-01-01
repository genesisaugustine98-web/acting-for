#!/usr/bin/env node
// Offline Mandate verifier. No network, no model calls.
//
//   node tools/verify.mjs
//   node tools/verify.mjs --vectors vectors/mandate-v1.json
//   node tools/verify.mjs --bundle evidence/mandate-case-bundle.json
//
// Exit code 0 only when every vector and bundle check passes.

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  keyFingerprint,
  mandateHash,
  verifyMandate,
  verifyReceiptChain,
} from "../js/mandate.js";
import { runVectors } from "./vector-runner.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function parseArgs(argv) {
  const args = { vectors: "vectors/mandate-v1.json", bundle: null, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--json") args.json = true;
    else if (a === "--vectors") args.vectors = argv[++i];
    else if (a === "--bundle") args.bundle = argv[++i];
    else if (a === "--help" || a === "-h") args.help = true;
    else throw new Error(`Unknown option: ${a}`);
  }
  return args;
}

async function readJson(rel) {
  return JSON.parse(await readFile(path.isAbsolute(rel) ? rel : path.join(ROOT, rel), "utf8"));
}

async function sha256File(rel) {
  const data = await readFile(path.isAbsolute(rel) ? rel : path.join(ROOT, rel));
  return createHash("sha256").update(data).digest("hex");
}

async function checkBundle(bundlePath) {
  const bundle = await readJson(bundlePath);
  const problems = [];
  const results = [];
  const expect = (name, ok, detail) => {
    results.push({ name, pass: Boolean(ok), detail: detail || "" });
    if (!ok) problems.push(`${name}${detail ? `: ${detail}` : ""}`);
  };

  expect("bundle format", bundle.format === "acting-for/evidence-bundle" && bundle.version === 1);

  const at = bundle.verifyAt || bundle.generatedAt;
  const pins = bundle.casePins || {};
  const mandate = bundle.case?.mandate;
  const caseCheck = await verifyMandate(mandate, {
    now: at,
    expectedPrincipalFingerprint: pins.principalFingerprint,
    expectedMandateHash: pins.mandateHash,
  });
  expect("case mandate signature, dates and pins", caseCheck.valid, caseCheck.reasons.join(" | "));
  expect("case trust anchor is pinned", caseCheck.anchor === "pinned", `got ${caseCheck.anchor}`);

  const hash = await mandateHash(mandate);
  expect("case mandate hash matches bundle", hash === bundle.checks?.caseMandateHash);
  const fp = await keyFingerprint(mandate.principal.key);
  expect("case principal fingerprint matches bundle", fp === bundle.checks?.casePrincipalFingerprint);

  const chain = await verifyReceiptChain(bundle.case?.receipts?.items || []);
  expect("case receipt chain", chain.ok, chain.reasons.join(" | "));
  expect("case receipt root", chain.root === bundle.checks?.receiptRoot, `got ${chain.root}`);
  expect("case receipt count", chain.count === bundle.checks?.receiptCount, `got ${chain.count}`);

  if (bundle.vectors) {
    const vectorResults = await runVectors(bundle.vectors);
    const failed = vectorResults.filter((r) => !r.pass);
    expect(
      "bundle vectors",
      failed.length === 0,
      failed.map((f) => `${f.id} (${f.problems.join("; ")})`).join(" | "),
    );
    results.push({ name: "bundle vector count", pass: true, detail: String(vectorResults.length) });
  }

  // Verify SHA-256SUMS next to the bundle when present.
  const sumsPath = path.join(path.dirname(path.isAbsolute(bundlePath) ? bundlePath : path.join(ROOT, bundlePath)), "SHA-256SUMS");
  try {
    const lines = (await readFile(sumsPath, "utf8")).split("\n").filter(Boolean);
    let bad = 0;
    for (const line of lines) {
      const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
      if (!match) {
        bad += 1;
        continue;
      }
      const actual = await sha256File(match[2]);
      if (actual !== match[1]) {
        bad += 1;
        problems.push(`checksum mismatch: ${match[2]}`);
      }
    }
    expect("SHA-256SUMS", bad === 0, `${lines.length} files checked`);
    expect("SHA-256SUMS bundle entry", lines.some((l) => l.endsWith("  evidence/mandate-case-bundle.json")));
  } catch {
    // The sums file is optional when verifying a bundle copied elsewhere.
  }

  return { ok: problems.length === 0, problems, results, bundlePath };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log("Usage: node tools/verify.mjs [--vectors FILE] [--bundle FILE] [--json]");
    return 0;
  }
  const vectors = await readJson(args.vectors);
  const vectorResults = await runVectors(vectors);
  let bundleResult = null;
  if (args.bundle) bundleResult = await checkBundle(args.bundle);

  const failed = vectorResults.filter((r) => !r.pass);
  const ok = failed.length === 0 && (!bundleResult || bundleResult.ok);

  if (args.json) {
    console.log(
      JSON.stringify(
        {
          ok,
          vectors: { source: args.vectors, total: vectorResults.length, passed: vectorResults.length - failed.length },
          failed: failed.map((f) => ({ id: f.id, problems: f.problems })),
          bundle: bundleResult,
        },
        null,
        2,
      ),
    );
  } else {
    console.log(`Vectors ${args.vectors}: ${vectorResults.length - failed.length}/${vectorResults.length} passed`);
    for (const f of failed) console.log(`  FAIL ${f.id}: ${f.problems.join("; ")}`);
    if (bundleResult) {
      for (const r of bundleResult.results) console.log(`  ${r.pass ? "ok  " : "FAIL"} ${r.name}${r.detail ? ` (${r.detail})` : ""}`);
      console.log(`Bundle ${args.bundle}: ${bundleResult.ok ? "PASS" : "FAIL"}`);
    }
    console.log(ok ? "PASS" : "FAIL");
  }
  return ok ? 0 : 1;
}

main().then(
  (code) => process.exit(code),
  (error) => {
    console.error(error?.message || error);
    process.exit(1);
  },
);
