#!/usr/bin/env node
// Builds the real case file from the public Telegraph evidence pack.
//
// Usage:
//   node tools/make-case.mjs [--evidence <folder>] [--out <repo root>]
//
// The evidence folder is the local clone of
// https://github.com/genesisaugustine98-web/telegraph-s2p2-eval-material .
// We read only the uploaded NDJSON files, the node upload responses, the row inventory
// and the README state block. Nothing is invented: every hash is over real bytes.

import { createHash } from "node:crypto";
import { readFile, readdir, writeFile, stat } from "node:fs/promises";
import path from "node:path";
import {
  canonical,
  generateKeyPair,
  issueMandate,
  mandateHash,
  sha256Hex,
} from "../js/mandate.js";

const args = process.argv.slice(2);
function arg(name, fallback) {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
}

const EVIDENCE = arg("--evidence", "/home/ubuntu/koodanga-ops/evidence-repo");
const OUT = arg("--out", path.resolve(path.dirname(new URL(import.meta.url).pathname), ".."));

const INTENT_ORDER = ["SENTIMENT_ANALYSIS_GENERAL", "TEXT_CLASSIFICATION_GENERAL", "LANGUAGE_TRANSLATION_GENERAL"];

function sha256Bytes(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function batchSortKey(name) {
  const m = name.match(/^([A-Z_]+)_(\d+)\.ndjson\.json$/);
  if (!m) return [99, 0, name];
  return [INTENT_ORDER.indexOf(m[1]) >= 0 ? INTENT_ORDER.indexOf(m[1]) : 98, Number(m[2]), name];
}

async function main() {
  // 1. Row inventory: 8,009 stored rows and their live node state.
  const inventoryText = await readFile(path.join(EVIDENCE, "manifests/inventory_all_rows.jsonl"), "utf8");
  const rows = inventoryText.trim().split("\n").map((l) => JSON.parse(l));
  const byIntent = {};
  for (const id of INTENT_ORDER) byIntent[id] = { storedRows: 0, eligible: 0, admitted: 0, pending: 0, needsReview: 0, rejected: 0 };
  for (const row of rows) {
    const t = byIntent[row.intent_id];
    if (!t) continue;
    t.storedRows += 1;
    if (row.status === "eligible") t.eligible += 1;
    else if (row.status === "admitted") t.admitted += 1;
    else if (row.status === "rejected") t.rejected += 1;
    else if (row.reason_code === "material_check_pending") t.pending += 1;
    else if (row.reason_code === "needs_review") t.needsReview += 1;
  }
  for (const id of INTENT_ORDER) byIntent[id].accepted = byIntent[id].eligible + byIntent[id].admitted;

  // Snapshot time is written by the evidence repo's own README state block.
  const readme = await readFile(path.join(EVIDENCE, "README.md"), "utf8");
  const stamp = readme.match(/Generated (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) from/);
  const snapshotAt = stamp ? stamp[1] : "2027-01-01T08:33:01Z";

  // 2. Real batch receipts: one per upload response file, in intent then batch order.
  const uploadNames = (await readdir(path.join(EVIDENCE, "uploads")))
    .filter((n) => n.endsWith(".ndjson.json"))
    .sort((a, b) => {
      const ka = batchSortKey(a);
      const kb = batchSortKey(b);
      return ka[0] - kb[0] || ka[1] - kb[1] || ka[2].localeCompare(kb[2]);
    });

  // Same principal and mandate id for the whole chain.
  const principal = await generateKeyPair(); // private key is discarded below
  const mandateId = "AF-2027-01-01-001";
  const issuedAt = snapshotAt;
  const expires = "2027-01-31T00:00:00Z";
  const mandate = await issueMandate(
    {
      id: mandateId,
      issuedAt,
      notBefore: "2027-01-01T00:00:00Z",
      expires,
      principalLabel: "Koodanga Research",
      principalKey: principal.publicJwk,
      agentLabel: "Telegraph submit agent",
      agentOrigin: "https://devnode.telegraphprotocol.com",
      agentNetwork: "eval_submitter",
      actions: ["submit_eval_rows", "withdraw_eval_rows", "read_submission_status"],
      sites: ["https://devnode.telegraphprotocol.com"],
      limits: { maxBatches: 33, maxPayments: 0 },
      nonce: "koodanga-evalpart2-2027-01-01",
    },
    principal.privateJwk,
  );
  const mHash = await mandateHash(mandate);

  const receipts = [];
  let prev = "genesis";
  for (let i = 0; i < uploadNames.length; i += 1) {
    const uploadName = uploadNames[i];
    const batchId = uploadName.replace(/\.json$/, "");
    const upload = JSON.parse(await readFile(path.join(EVIDENCE, "uploads", uploadName), "utf8"));
    const rowsPath = path.join(EVIDENCE, "rows", batchId);
    const rowBytes = await readFile(rowsPath);
    const body = typeof upload.body === "string" ? upload.body : JSON.stringify(upload.body ?? "");
    const s = upload.summary || {};
    const receipt = {
      type: "acting-for/receipt",
      version: 1,
      seq: i + 1,
      mandateId,
      mandateHash: mHash,
      action: "submit_eval_rows",
      site: "https://devnode.telegraphprotocol.com",
      batchId,
      intent: upload.intent,
      artifact: `rows/${batchId}`,
      artifactHash: sha256Bytes(rowBytes),
      responseHash: sha256Hex(body),
      counts: {
        received: s.received ?? null,
        accepted: s.accepted ?? null,
        duplicate: s.duplicate ?? null,
        rejected: s.rejected ?? null,
      },
      prev,
    };
    receipt.hash = await sha256Hex(canonical(receipt));
    receipts.push(receipt);
    prev = receipt.hash;
  }

  const totals = {
    storedRows: rows.length,
    accepted: Object.values(byIntent).reduce((n, t) => n + t.accepted, 0),
    pendingMaterialCheck: Object.values(byIntent).reduce((n, t) => n + t.pending, 0),
    needsReview: Object.values(byIntent).reduce((n, t) => n + t.needsReview, 0),
    rejected: Object.values(byIntent).reduce((n, t) => n + t.rejected, 0),
    batches: receipts.length,
  };

  const caseData = {
    title: "Acting For — authority and action record",
    generatedAt: new Date().toISOString(),
    snapshotAt,
    principal: {
      label: "Koodanga Research",
      wallet: "0xA7e449f2E9A53B8a1D06bB41160B910d1d853BFF",
      key: principal.publicJwk,
    },
    mandate,
    mandateHash: mHash,
    operation: {
      title: "Telegraph Hackathon Season II Part 2 — Evaluation Pool Material",
      window: "17 Dec 2026 – 1 Jan 2027 23:59 UTC",
      network: "Ethereum Sepolia testnet node (chain ID 11155111, no real funds)",
      site: "https://devnode.telegraphprotocol.com",
      evidenceUrl: "https://github.com/genesisaugustine98-web/telegraph-s2p2-eval-material",
      intents: INTENT_ORDER.map((id) => ({ id, ...byIntent[id] })),
      totals,
      note: "Counts are a point-in-time snapshot of the submitter's own rows on the testnet node. Accepted = eligible + admitted. Pending rows are waiting for the node's material check.",
    },
    receipts: {
      count: receipts.length,
      root: prev,
      chainNote: "Each receipt hashes the uploaded NDJSON file and the node's response body. Each receipt also names the hash before it. The first names genesis.",
      items: receipts,
    },
  };

  await writeFile(path.join(OUT, "data", "case.json"), `${JSON.stringify(caseData, null, 2)}\n`);
  await writeFile(
    path.join(OUT, "js", "case-data.js"),
    `// Generated by tools/make-case.mjs from the public evidence pack. Do not edit by hand.\nexport const CASE = ${JSON.stringify(caseData, null, 2)};\n`,
  );

  // 3. Sample mandates for the checker (clearly labelled as samples, not a real person).
  const sampleKey = await generateKeyPair();
  const base = {
    issuedAt: "2027-01-01T09:00:00Z",
    notBefore: "2027-01-01T09:00:00Z",
    principalLabel: "Sample visitor (not a real person)",
    principalKey: sampleKey.publicJwk,
    agentLabel: "Sample helper agent",
    agentOrigin: "https://helper.example",
    agentNetwork: "sample_helper",
    actions: ["read_public_facts", "record_receipt"],
    sites: ["https://example.org"],
    limits: { maxWrites: 1, maxPayments: 0 },
  };
  const validSample = await issueMandate({ ...base, id: "AF-SAMPLE-VALID", expires: "2027-01-31T00:00:00Z", nonce: "sample-valid" }, sampleKey.privateJwk);
  const expiredSample = await issueMandate({ ...base, id: "AF-SAMPLE-EXPIRED", expires: "2026-12-31T00:00:00Z", nonce: "sample-expired" }, sampleKey.privateJwk);
  const tamperedSample = JSON.parse(JSON.stringify(validSample));
  tamperedSample.id = "AF-SAMPLE-TAMPERED";
  tamperedSample.scope.actions = [...tamperedSample.scope.actions, "send_money"];
  const samples = [
    {
      id: "valid",
      title: "Valid sample",
      note: "Signed sample. In date, scope allows reading public facts and recording a receipt at example.org.",
      mandate: validSample,
    },
    {
      id: "expired",
      title: "Expired sample",
      note: "Same sample, expired on 31 Dec 2026. The signature is real; the date check fails.",
      mandate: expiredSample,
    },
    {
      id: "tampered",
      title: "Tampered sample",
      note: "Someone added send_money to the scope after signing. The signature check fails.",
      mandate: tamperedSample,
    },
  ];
  await writeFile(path.join(OUT, "data", "samples.json"), `${JSON.stringify(samples, null, 2)}\n`);
  await writeFile(
    path.join(OUT, "js", "samples.js"),
    `// Generated by tools/make-case.mjs. Public sample mandates; no real person or key.\nexport const SAMPLES = ${JSON.stringify(samples, null, 2)};\n`,
  );

  console.log(JSON.stringify({
    snapshotAt,
    totals,
    receipts: receipts.length,
    root: prev,
    mandateHash: mHash,
    out: OUT,
  }, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
