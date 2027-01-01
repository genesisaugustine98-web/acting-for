// Runs the published Mandate conformance vectors and compares each result with the
// expected outcome. No network, no provider calls.

import {
  canonical,
  sha256Hex,
  verifyAck,
  verifyMandate,
  verifyMandateChain,
  verifyPermit,
  verifyReceiptChain,
  verifyRevocationList,
} from "../js/mandate.js";
import { authorizeRequest } from "../js/authority.js";

export async function runVectorCase(vector) {
  switch (vector.kind) {
    case "mandate":
      return verifyMandate(vector.input, vector.options || {});
    case "chain":
      return verifyMandateChain(vector.input, vector.options || {});
    case "ack":
      return verifyAck(vector.input, vector.options || {});
    case "receipts": {
      const result = await verifyReceiptChain(vector.input, vector.options || {});
      return { ...result, valid: result.ok };
    }
    case "revocations":
      return verifyRevocationList(vector.input, vector.options || {});
    case "permit":
      return verifyPermit(vector.input, vector.options || {});
    case "authorization":
      return authorizeRequest(vector.input.mandate, vector.input.request, vector.options || {});
    case "canonical": {
      const canon = canonical(vector.input);
      return { valid: true, canonical: canon, sha256: await sha256Hex(canon) };
    }
    default:
      return { valid: false, reasons: [`Unknown vector kind: ${vector.kind}`] };
  }
}

export function compareExpectation(result, expect = {}) {
  const problems = [];
  const gotValid = result.valid !== undefined ? result.valid : result.ok;
  if (expect.valid !== undefined && Boolean(gotValid) !== expect.valid) {
    problems.push(`valid: expected ${expect.valid}, got ${gotValid}`);
  }
  if (expect.allowed !== undefined && Boolean(result.allowed) !== expect.allowed) {
    problems.push(`allowed: expected ${expect.allowed}, got ${result.allowed}`);
  }
  if (expect.fresh !== undefined && Boolean(result.fresh) !== expect.fresh) {
    problems.push(`fresh: expected ${expect.fresh}, got ${result.fresh}`);
  }
  if (expect.anchor !== undefined && result.anchor !== expect.anchor) {
    problems.push(`anchor: expected ${expect.anchor}, got ${result.anchor}`);
  }
  if (expect.instructionsStatus !== undefined) {
    const got = result.instructions?.status ?? null;
    if (got !== expect.instructionsStatus) {
      problems.push(`instructions.status: expected ${expect.instructionsStatus}, got ${got}`);
    }
  }
  if (expect.checks) {
    for (const [key, value] of Object.entries(expect.checks)) {
      if (result.checks?.[key] !== value) {
        problems.push(`checks.${key}: expected ${value}, got ${result.checks?.[key]}`);
      }
    }
  }
  if (expect.reasonIncludes) {
    const text = (result.reasons || []).join(" ").toLowerCase();
    for (const needle of expect.reasonIncludes) {
      if (!text.includes(String(needle).toLowerCase())) {
        problems.push(`reasons missing "${needle}"; got: ${(result.reasons || []).join(" | ")}`);
      }
    }
  }
  if (expect.reasonExcludes) {
    const text = (result.reasons || []).join(" ").toLowerCase();
    for (const needle of expect.reasonExcludes) {
      if (text.includes(String(needle).toLowerCase())) {
        problems.push(`reasons should not include "${needle}"; got: ${(result.reasons || []).join(" | ")}`);
      }
    }
  }
  if (expect.canonical !== undefined && result.canonical !== expect.canonical) {
    problems.push(`canonical: expected ${JSON.stringify(expect.canonical)}, got ${JSON.stringify(result.canonical)}`);
  }
  if (expect.sha256 !== undefined && result.sha256 !== expect.sha256) {
    problems.push(`sha256: expected ${expect.sha256}, got ${result.sha256}`);
  }
  return { pass: problems.length === 0, problems };
}

export async function runVectors(vectors) {
  const results = [];
  for (const vector of vectors.cases || []) {
    let result;
    try {
      result = await runVectorCase(vector);
    } catch (error) {
      result = { valid: false, reasons: [`Vector threw: ${error?.message || error}`] };
    }
    const comparison = compareExpectation(result, vector.expect || {});
    results.push({
      id: vector.id,
      kind: vector.kind,
      clause: vector.clause || "",
      pass: comparison.pass,
      problems: comparison.problems,
      result,
    });
  }
  return results;
}
