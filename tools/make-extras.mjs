#!/usr/bin/env node
// Generates the extra demo samples, conformance vectors and offline evidence bundle.
// It never changes the real case or the three original samples. Run from the repo:
//   node tools/make-extras.mjs

import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CASE } from "../js/case-data.js";
import { SAMPLES } from "../js/samples.js";
import {
  canonical,
  generateKeyPair,
  issueAck,
  issueDelegatedMandate,
  issueMandate,
  issuePermit,
  issueRevocationList,
  keyFingerprint,
  mandateHash,
  sha256Hex,
  signObject,
} from "../js/mandate.js";
import { runVectors } from "./vector-runner.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const T0 = "2027-01-01T09:00:00Z";
const CLOCK = "2027-01-01T09:30:00Z";
const PINS = {
  principalFingerprint: "31f73f4667677a979196a62c10cd19f806404436a27994768f71ef4b8c5392a0",
  mandateHash: "533e87de1afdeea147eb8ee6c000f1621d0775015c6c6877a624e6ad703b0e1a",
};
const clone = (value) => JSON.parse(JSON.stringify(value));
const sha256File = async (rel) => createHash("sha256").update(await readFile(path.join(ROOT, rel))).digest("hex");
const writeJson = (rel, value) => writeFile(path.join(ROOT, rel), `${JSON.stringify(value, null, 2)}\n`);

async function main() {
  await mkdir(path.join(ROOT, "vectors"), { recursive: true });
  await mkdir(path.join(ROOT, "evidence"), { recursive: true });
  await mkdir(path.join(ROOT, "schemas"), { recursive: true });

  // 1. Extra samples: a delegated chain, a widened (bad) chain, and instruction-bound samples.
  const principal = await generateKeyPair();
  const orchestrator = await generateKeyPair();
  const reader = await generateKeyPair();
  const otherAgent = await generateKeyPair();
  const grandchildAgent = await generateKeyPair();
  const root = await issueMandate(
    {
      id: "AF-SAMPLE-DELEGATE-ROOT",
      issuedAt: T0,
      notBefore: T0,
      expires: "2027-01-31T00:00:00Z",
      principalLabel: "Sample visitor (not a real person)",
      principalKey: principal.publicJwk,
      agentLabel: "Sample orchestrator agent",
      agentOrigin: "https://helper.example",
      agentNetwork: "sample_helper",
      agentKey: orchestrator.publicJwk,
      actions: ["read_public_facts", "record_receipt"],
      sites: ["https://example.org"],
      limits: { maxWrites: 2, maxPayments: 0 },
      nonce: "sample-delegate-root",
    },
    principal.privateJwk,
  );
  const childFields = {
    id: "AF-SAMPLE-DELEGATED",
    issuedAt: "2027-01-01T09:05:00Z",
    notBefore: "2027-01-01T09:05:00Z",
    expires: "2027-01-15T00:00:00Z",
    agentLabel: "Sample reader sub-agent",
    agentOrigin: "https://reader.example",
    agentNetwork: "sample_reader",
    agentKey: reader.publicJwk,
    actions: ["read_public_facts"],
    sites: ["https://example.org"],
    limits: { maxWrites: 1, maxPayments: 0 },
    nonce: "sample-delegated",
  };
  const child = await issueDelegatedMandate(childFields, root, orchestrator.privateJwk);
  const widened = await issueDelegatedMandate(
    {
      ...childFields,
      id: "AF-SAMPLE-DELEGATED-WIDENED",
      agentLabel: "Sample widening sub-agent",
      agentKey: otherAgent.publicJwk,
      actions: ["read_public_facts", "send_money"],
      limits: { maxWrites: 5, maxPayments: 0 },
      expires: "2027-02-15T00:00:00Z",
      nonce: "sample-delegated-widened",
    },
    root,
    orchestrator.privateJwk,
  );

  const instructionText = "Read public facts from example.org and record at most one receipt. Do not send money.";
  const instructionKey = await generateKeyPair();
  const instructionMandate = await issueMandate(
    {
      id: "AF-SAMPLE-INSTRUCTIONS",
      issuedAt: T0,
      notBefore: T0,
      expires: "2027-01-31T00:00:00Z",
      principalLabel: "Sample visitor (not a real person)",
      principalKey: instructionKey.publicJwk,
      agentLabel: "Sample instructed agent",
      agentOrigin: "https://helper.example",
      agentNetwork: "sample_helper",
      actions: ["read_public_facts", "record_receipt"],
      sites: ["https://example.org"],
      limits: { maxWrites: 1, maxPayments: 0 },
      instructionsHash: await sha256Hex(instructionText),
      nonce: "sample-instructions",
    },
    instructionKey.privateJwk,
  );

  const extraSamples = [
    {
      id: "delegated",
      title: "Delegated (narrowed) sample",
      note: "The principal authorised an orchestrator agent. That agent signed a narrower mandate for a sub-agent: fewer actions, a lower write limit and a shorter expiry. The root key checks the chain.",
      kind: "chain",
      chain: [root, child],
      mandate: child,
    },
    {
      id: "delegated-widened",
      title: "Delegated (invalid: scope widened) sample",
      note: "The same root, but the sub-agent was given an extra action (send_money), a higher write limit and a later expiry than its parent. The signature is real; attenuation fails.",
      kind: "chain",
      chain: [root, widened],
      mandate: widened,
    },
    {
      id: "instructions",
      title: "Instruction-bound sample",
      note: "The mandate also binds a SHA-256 hash of the agent's instructions. Checking with the matching instructions passes.",
      mandate: instructionMandate,
      instructions: instructionText,
    },
    {
      id: "instructions-drift",
      title: "Instruction drift sample",
      note: "The same signed mandate, checked with different instructions. The signature and scope pass, but the drift check fails.",
      mandate: instructionMandate,
      verifyInstructions: `${instructionText} Also send money to an unknown site.`,
    },
  ];

  // 2. Shared fixtures for vectors.
  const now = CLOCK;
  const caseChecks = {
    structure: true,
    signature: true,
    notBefore: true,
    notExpired: true,
    notRevoked: true,
    scope: true,
  };
  const attacker = await generateKeyPair();
  const { signature: _oldSig, ...caseUnsigned } = CASE.mandate;
  const fakeCase = {
    ...clone(caseUnsigned),
    principal: { label: "Forged principal", key: attacker.publicJwk },
  };
  fakeCase.signature = await signObject(fakeCase, attacker.privateJwk);

  const futureKey = await generateKeyPair();
  const notYet = await issueMandate(
    {
      id: "AF-SAMPLE-NOT-YET",
      issuedAt: "2027-01-02T00:00:00Z",
      notBefore: "2027-01-02T00:00:00Z",
      expires: "2027-01-09T00:00:00Z",
      principalLabel: "Sample visitor (not a real person)",
      principalKey: futureKey.publicJwk,
      agentLabel: "Sample helper agent",
      agentOrigin: "https://helper.example",
      actions: ["read_public_facts"],
      sites: ["https://example.org"],
      limits: { maxWrites: 0, maxPayments: 0 },
      nonce: "sample-not-yet",
    },
    futureKey.privateJwk,
  );

  const revKey = await generateKeyPair();
  const revokedMandate = await issueMandate(
    {
      id: "AF-SAMPLE-REVOKED-LIST",
      issuedAt: T0,
      notBefore: T0,
      expires: "2027-01-31T00:00:00Z",
      principalLabel: "Sample visitor (not a real person)",
      principalKey: revKey.publicJwk,
      agentLabel: "Sample revoked agent",
      agentOrigin: "https://helper.example",
      actions: ["read_public_facts"],
      sites: ["https://example.org"],
      limits: { maxWrites: 0, maxPayments: 0 },
      nonce: "sample-revoked-list",
    },
    revKey.privateJwk,
  );
  const issuer = await generateKeyPair();
  const freshRevocations = await issueRevocationList(
    {
      issuerLabel: "Sample status issuer (not a real person)",
      issuerKey: issuer.publicJwk,
      issuedAt: T0,
      expiresAt: "2027-01-02T00:00:00Z",
      entries: [{ id: revokedMandate.id, revokedAt: "2027-01-01T09:20:00Z", reason: "sample revocation" }],
    },
    issuer.privateJwk,
  );
  const expiredRevocations = await issueRevocationList(
    {
      issuerLabel: "Sample status issuer (not a real person)",
      issuerKey: issuer.publicJwk,
      issuedAt: "2027-01-01T08:00:00Z",
      expiresAt: "2027-01-01T09:15:00Z",
      entries: [{ id: revokedMandate.id, revokedAt: "2027-01-01T09:20:00Z", reason: "stale sample revocation" }],
    },
    issuer.privateJwk,
  );
  const tamperedRevocations = clone(freshRevocations);
  tamperedRevocations.entries[0].reason = "changed after signing";

  const partnerPair = await generateKeyPair();
  const caseHash = await mandateHash(CASE.mandate);
  const ack = await issueAck(
    {
      mandateId: CASE.mandate.id,
      mandateHash: caseHash,
      verdict: "valid",
      checks: caseChecks,
      partnerLabel: "Sample Counterparty Desk",
      at: CLOCK,
      partnerKey: partnerPair.publicJwk,
    },
    partnerPair.privateJwk,
  );
  const ackTampered = { ...clone(ack), at: "2027-01-01T10:00:00.000Z" };

  const permitRequest = {
    action: "submit_eval_rows",
    site: "https://devnode.telegraphprotocol.com",
    args: { batch: 1 },
    nonce: "permit-sample-1",
    expiresAt: "2027-01-01T10:00:00Z",
  };
  const permit = await issuePermit(
    {
      mandateId: CASE.mandate.id,
      mandateHash: caseHash,
      request: permitRequest,
      issuedAt: CLOCK,
      partnerLabel: "Sample Counterparty Desk",
      partnerKey: partnerPair.publicJwk,
    },
    partnerPair.privateJwk,
  );

  // Delegation error variants.
  const wrongParentHash = clone(child);
  wrongParentHash.parent.hash = "0".repeat(64);
  const wrongSigner = await issueDelegatedMandate(
    { ...clone(childFields), id: "AF-SAMPLE-WRONG-SIGNER", nonce: "sample-wrong-signer" },
    root,
    reader.privateJwk,
  );
  const swappedPrincipalKey = await generateKeyPair();
  const swappedPrincipal = await issueMandate(
    {
      ...clone(childFields),
      id: "AF-SAMPLE-PRINCIPAL-SWAP",
      principalLabel: "Mallory",
      principalKey: swappedPrincipalKey.publicJwk,
      parent: { id: root.id, hash: await mandateHash(root) },
      nonce: "sample-principal-swap",
    },
    orchestrator.privateJwk,
  );
  const repeatedAgent = await issueDelegatedMandate(
    {
      ...clone(childFields),
      id: "AF-SAMPLE-REPEAT-AGENT",
      agentLabel: root.agent.label,
      agentKey: orchestrator.publicJwk,
      nonce: "sample-repeat-agent",
    },
    root,
    orchestrator.privateJwk,
  );
  const grandchild = await issueDelegatedMandate(
    {
      id: "AF-SAMPLE-GRANDCHILD",
      issuedAt: "2027-01-01T09:10:00Z",
      notBefore: "2027-01-01T09:10:00Z",
      expires: "2027-01-10T00:00:00Z",
      agentLabel: "Sample grandchild sub-agent",
      agentOrigin: "https://grandchild.example",
      agentNetwork: "sample_grandchild",
      agentKey: grandchildAgent.publicJwk,
      actions: ["read_public_facts"],
      sites: ["https://example.org"],
      limits: { maxWrites: 0, maxPayments: 0 },
      nonce: "sample-grandchild",
    },
    child,
    reader.privateJwk,
  );

  // Receipt chain variants.
  const receipts = CASE.receipts.items;
  const tamperedReceipts = clone(receipts);
  tamperedReceipts[0].action = "withdraw_eval_rows";
  const gapReceipts = clone(receipts).filter((_, i) => i !== 1);

  const validSample = SAMPLES.find((s) => s.id === "valid").mandate;
  const expiredSample = SAMPLES.find((s) => s.id === "expired").mandate;
  const tamperedSample = SAMPLES.find((s) => s.id === "tampered").mandate;

  // 3. Conformance vectors.
  const canonicalCase = async (id, clause, input, note) => {
    const canon = canonical(input);
    return {
      id,
      kind: "canonical",
      clause,
      note,
      input,
      expect: { valid: true, canonical: canon, sha256: await sha256Hex(canon) },
    };
  };
  const cases = [
    // Mandates and trust anchors.
    { id: "mandate-valid", kind: "mandate", clause: "mandate.verify", input: validSample, options: { now }, expect: { valid: true, anchor: "embedded" } },
    { id: "mandate-expired", kind: "mandate", clause: "mandate.dates", input: expiredSample, options: { now }, expect: { valid: false, reasonIncludes: ["expired"] } },
    { id: "mandate-tampered", kind: "mandate", clause: "mandate.signature", input: tamperedSample, options: { now }, expect: { valid: false, reasonIncludes: ["signature"] } },
    {
      id: "case-pinned",
      kind: "mandate",
      clause: "trust.pinning",
      input: CASE.mandate,
      options: { now, expectedPrincipalFingerprint: PINS.principalFingerprint, expectedMandateHash: PINS.mandateHash },
      expect: { valid: true, anchor: "pinned", checks: { expectedPrincipal: true, expectedHash: true } },
    },
    {
      id: "case-swapped-key-unpinned",
      kind: "mandate",
      clause: "trust.anchor-rule",
      note: "A self-consistent forgery passes when no key or hash is pinned. This is why pinning matters.",
      input: fakeCase,
      options: { now },
      expect: { valid: true, anchor: "embedded" },
    },
    {
      id: "case-swapped-key-pinned",
      kind: "mandate",
      clause: "trust.pinning",
      input: fakeCase,
      options: { now, expectedPrincipalFingerprint: PINS.principalFingerprint, expectedMandateHash: PINS.mandateHash },
      expect: { valid: false, anchor: "mismatch", reasonIncludes: ["pinned key", "pinned mandate"] },
    },
    { id: "mandate-not-yet-valid", kind: "mandate", clause: "mandate.dates", input: notYet, options: { now }, expect: { valid: false, reasonIncludes: ["not valid until"] } },
    { id: "mandate-wrong-action", kind: "mandate", clause: "mandate.scope", input: validSample, options: { now, request: { action: "send_money", site: "https://example.org" } }, expect: { valid: false, reasonIncludes: ["not in the mandate scope"] } },
    { id: "mandate-wrong-site", kind: "mandate", clause: "mandate.scope", input: validSample, options: { now, request: { action: "record_receipt", site: "https://evil.example" } }, expect: { valid: false, reasonIncludes: ["site"] } },
    { id: "mandate-local-revoked", kind: "mandate", clause: "mandate.revocation", input: validSample, options: { now, revoked: ["AF-SAMPLE-VALID"] }, expect: { valid: false, reasonIncludes: ["was revoked"] } },
    { id: "mandate-text-too-long", kind: "mandate", clause: "input.cap", input: " ".repeat(100001), options: { now }, expect: { valid: false, reasonIncludes: ["too long"] } },
    { id: "mandate-invalid-json", kind: "mandate", clause: "input.parse", input: "not json", options: { now }, expect: { valid: false, reasonIncludes: ["not valid JSON"] } },

    // Instruction binding.
    { id: "instructions-match", kind: "mandate", clause: "instructions.binding", input: instructionMandate, options: { now, instructions: instructionText, requireInstructions: true }, expect: { valid: true, instructionsStatus: "match", checks: { instructions: true } } },
    { id: "instructions-mismatch", kind: "mandate", clause: "instructions.binding", input: instructionMandate, options: { now, instructions: `${instructionText} Also send money.`, requireInstructions: true }, expect: { valid: false, instructionsStatus: "mismatch", reasonIncludes: ["do not match"] } },
    { id: "instructions-required-missing", kind: "mandate", clause: "instructions.fail-closed", input: instructionMandate, options: { now, requireInstructions: true }, expect: { valid: false, instructionsStatus: "not_supplied", reasonIncludes: ["not supplied"] } },
    { id: "instructions-skip-is-explicit", kind: "mandate", clause: "instructions.no-silent-pass", input: instructionMandate, options: { now }, expect: { valid: true, instructionsStatus: "not_supplied" } },

    // Revocation lists and fail-closed freshness.
    { id: "revocations-valid", kind: "revocations", clause: "revocations.signature", input: freshRevocations, options: { now }, expect: { valid: true, fresh: true, checks: { signature: true, fresh: true } } },
    { id: "revocations-expired-fail-closed", kind: "revocations", clause: "revocations.freshness", input: expiredRevocations, options: { now, requireFresh: true }, expect: { valid: false, fresh: false, reasonIncludes: ["expired"] } },
    { id: "revocations-bad-issuer-pin", kind: "revocations", clause: "revocations.issuer", input: freshRevocations, options: { now, expectedIssuerFingerprint: "0".repeat(64) }, expect: { valid: false, reasonIncludes: ["pinned issuer key"] } },
    { id: "revocations-tampered", kind: "revocations", clause: "revocations.signature", input: tamperedRevocations, options: { now }, expect: { valid: false, reasonIncludes: ["signature"] } },
    { id: "revocations-list-blocks-mandate", kind: "mandate", clause: "revocations.cascade", input: revokedMandate, options: { now, revocationList: freshRevocations, requireFreshRevocations: true }, expect: { valid: false, checks: { notRevoked: false, revocations: true }, reasonIncludes: ["was revoked"] } },
    { id: "revocations-stale-list-blocks-mandate", kind: "mandate", clause: "revocations.fail-closed", input: validSample, options: { now, revocationList: expiredRevocations, requireFreshRevocations: true }, expect: { valid: false, checks: { revocations: false }, reasonIncludes: ["Revocation list"] } },
    { id: "revocations-missing-fails-closed", kind: "mandate", clause: "revocations.fail-closed", input: validSample, options: { now, requireFreshRevocations: true }, expect: { valid: false, checks: { revocations: false }, reasonIncludes: ["required"] } },

    // Delegation and attenuation.
    { id: "delegation-valid", kind: "chain", clause: "delegation.attenuation", input: [root, child], options: { now }, expect: { valid: true, checks: { attenuation: true, principal: true, links: true, signatures: true } } },
    { id: "delegation-widened", kind: "chain", clause: "delegation.attenuation", input: [root, widened], options: { now }, expect: { valid: false, checks: { attenuation: false }, reasonIncludes: ["adds an action", "looser", "expires after"] } },
    { id: "delegation-wrong-parent-hash", kind: "chain", clause: "delegation.link", input: [root, wrongParentHash], options: { now }, expect: { valid: false, checks: { links: false }, reasonIncludes: ["parent hash"] } },
    { id: "delegation-wrong-signer", kind: "chain", clause: "delegation.signer", input: [root, wrongSigner], options: { now }, expect: { valid: false, checks: { signatures: false }, reasonIncludes: ["signature"] } },
    { id: "delegation-principal-swap", kind: "chain", clause: "delegation.principal", input: [root, swappedPrincipal], options: { now }, expect: { valid: false, checks: { principal: false }, reasonIncludes: ["accountable principal"] } },
    { id: "delegation-repeat-agent", kind: "chain", clause: "delegation.agent-reuse", input: [root, repeatedAgent], options: { now }, expect: { valid: false, checks: { agents: false }, reasonIncludes: ["appears more than once"] } },
    { id: "delegation-depth-limit", kind: "chain", clause: "delegation.depth", input: [root, child, grandchild], options: { now, maxDepth: 1 }, expect: { valid: false, checks: { depth: false }, reasonIncludes: ["deeper than"] } },
    { id: "delegation-ancestor-revoked", kind: "chain", clause: "delegation.revocation-cascade", input: [root, child], options: { now, revoked: [root.id] }, expect: { valid: false, checks: { revocations: false }, reasonIncludes: ["was revoked", "parent mandate"] } },

    // Acknowledgements.
    { id: "ack-valid", kind: "ack", clause: "ack.verify", input: ack, options: { mandateHash: caseHash, mandateId: CASE.mandate.id }, expect: { valid: true } },
    { id: "ack-wrong-mandate", kind: "ack", clause: "ack.binding", input: ack, options: { mandateHash: "0".repeat(64) }, expect: { valid: false, reasonIncludes: ["different mandate"] } },
    { id: "ack-tampered", kind: "ack", clause: "ack.signature", input: ackTampered, options: {}, expect: { valid: false, reasonIncludes: ["signature"] } },
    { id: "ack-bad-partner-pin", kind: "ack", clause: "trust.pinning", input: ack, options: { expectedPartnerFingerprint: "0".repeat(64) }, expect: { valid: false, reasonIncludes: ["pinned key"] } },

    // Receipt chain.
    { id: "receipts-valid", kind: "receipts", clause: "receipts.chain", input: receipts, expect: { valid: true } },
    { id: "receipts-tampered", kind: "receipts", clause: "receipts.chain", input: tamperedReceipts, expect: { valid: false, reasonIncludes: ["does not match its own hash"] } },
    { id: "receipts-gap", kind: "receipts", clause: "receipts.chain", input: gapReceipts, expect: { valid: false, reasonIncludes: ["does not point"] } },

    // Action permits.
    { id: "permit-valid", kind: "permit", clause: "permit.exact-action", input: permit, options: { now, request: permitRequest, mandateHash: caseHash, mandateId: CASE.mandate.id }, expect: { valid: true } },
    { id: "permit-wrong-request", kind: "permit", clause: "permit.exact-action", input: permit, options: { now, request: { ...permitRequest, args: { batch: 2 } } }, expect: { valid: false, reasonIncludes: ["different action request"] } },
    { id: "permit-expired", kind: "permit", clause: "permit.expiry", input: permit, options: { now: "2027-01-01T11:00:00Z", request: permitRequest }, expect: { valid: false, reasonIncludes: ["expired"] } },
    { id: "permit-replayed", kind: "permit", clause: "permit.replay", input: permit, options: { now, seenNonces: [permitRequest.nonce] }, expect: { valid: false, checks: { notReplayed: false }, reasonIncludes: ["already been used"] } },
    { id: "permit-wrong-mandate", kind: "permit", clause: "permit.mandate", input: permit, options: { now, mandateHash: "0".repeat(64) }, expect: { valid: false, reasonIncludes: ["different mandate"] } },
    { id: "permit-bad-partner-pin", kind: "permit", clause: "trust.pinning", input: permit, options: { now, expectedPartnerFingerprint: "0".repeat(64) }, expect: { valid: false, reasonIncludes: ["pinned permit key"] } },

    // Point-of-action authorization and limits.
    { id: "authorize-allow", kind: "authorization", clause: "authorize.limits", input: { mandate: validSample, request: { action: "record_receipt", site: "https://example.org", usage: { writes: 1 }, nonce: "n1" } }, options: { now, ledger: { used: { writes: 0 } } }, expect: { allowed: true } },
    { id: "authorize-over-limit", kind: "authorization", clause: "authorize.limits", input: { mandate: validSample, request: { action: "record_receipt", site: "https://example.org", usage: { writes: 1 }, nonce: "n2" } }, options: { now, ledger: { used: { writes: 1 } } }, expect: { allowed: false, checks: { limits: false }, reasonIncludes: ["above the mandate limit"] } },
    { id: "authorize-payment-denied", kind: "authorization", clause: "authorize.limits", input: { mandate: validSample, request: { action: "record_receipt", site: "https://example.org", amount: 5 } }, options: { now, ledger: { used: { writes: 0 } } }, expect: { allowed: false, checks: { limits: false }, reasonIncludes: ["no maxAmount"] } },
    { id: "authorize-scope-denied", kind: "authorization", clause: "authorize.scope", input: { mandate: validSample, request: { action: "send_money", site: "https://example.org" } }, options: { now }, expect: { allowed: false, reasonIncludes: ["not in the mandate scope"] } },
    { id: "authorize-nonce-replay", kind: "authorization", clause: "authorize.replay", input: { mandate: validSample, request: { action: "record_payload", site: "https://example.org", nonce: "n1" } }, options: { now, seenNonces: ["n1"] }, expect: { allowed: false, checks: { replay: false }, reasonIncludes: ["already been used"] } },
    { id: "authorize-expired-request", kind: "authorization", clause: "authorize.expiry", input: { mandate: validSample, request: { action: "record_receipt", site: "https://example.org", usage: { writes: 1 }, expiresAt: "2027-01-01T09:00:00Z" } }, options: { now, ledger: { used: { writes: 0 } } }, expect: { allowed: false, checks: { expiry: false }, reasonIncludes: ["expired"] } },

    // Canonicalisation examples for another language's verifier.
    await canonicalCase("canonical-basic", "canonical.order", { b: 1, a: [true, null, "x"] }, "Keys sort; arrays keep order; no whitespace."),
    await canonicalCase("canonical-nested", "canonical.order", { z: { b: false, a: "café" }, a: 0.5 }, "Nested keys sort; non-ASCII stays as UTF-8 text."),
    await canonicalCase("canonical-numbers", "canonical.numbers", { b: 0, a: 1000000, c: -5 }, "Integers keep their plain decimal form."),
  ];

  // Fix the authorization vector that deliberately uses an action outside the sample.
  const badAuth = cases.find((c) => c.id === "authorize-nonce-replay");
  badAuth.input.request.action = "record_receipt";
  badAuth.input.request.usage = { writes: 1 };
  badAuth.options.ledger = { used: { writes: 0 } };

  const vectors = {
    format: "acting-for/vectors",
    version: 1,
    name: "mandate-v1",
    generatedAt: new Date().toISOString(),
    clock: CLOCK,
    note: "Each case names the check it exercises. Run with: node tools/verify.mjs",
    cases,
  };
  const check = await runVectors(vectors);
  const failed = check.filter((r) => !r.pass);
  if (failed.length) {
    for (const f of failed) console.error(`FAIL ${f.id}: ${f.problems.join("; ")}`);
    throw new Error(`${failed.length} vector expectations failed while generating.`);
  }

  const bundle = {
    format: "acting-for/evidence-bundle",
    version: 1,
    generatedAt: new Date().toISOString(),
    title: CASE.title,
    verifyAt: CASE.snapshotAt,
    note: "A copy of the published case record, sample mandates, evidential checks and the conformance vectors. Verify offline with: node tools/verify.mjs --bundle evidence/mandate-case-bundle.json",
    casePins: PINS,
    checks: {
      caseMandateId: CASE.mandate.id,
      caseMandateHash: caseHash,
      casePrincipalFingerprint: await keyFingerprint(CASE.mandate.principal.key),
      receiptCount: CASE.receipts.count,
      receiptRoot: CASE.receipts.root,
    },
    case: CASE,
    samples: { original: SAMPLES, extras: extraSamples },
    vectors,
  };

  await writeJson("data/extra-samples.json", extraSamples);
  await writeFile(
    path.join(ROOT, "js", "extra-samples.js"),
    `// Generated by tools/make-extras.mjs. Public demo samples; no real person or key.\nexport const EXTRA_SAMPLES = ${JSON.stringify(extraSamples, null, 2)};\n`,
  );
  await writeJson("vectors/mandate-v1.json", vectors);
  await writeJson("evidence/mandate-case-bundle.json", bundle);

  const schemaFiles = (await readdir(path.join(ROOT, "schemas"))).filter((f) => f.endsWith(".json")).sort();
  const summed = [
    "evidence/mandate-case-bundle.json",
    "data/case.json",
    "data/samples.json",
    "data/extra-samples.json",
    "vectors/mandate-v1.json",
    ...schemaFiles.map((f) => `schemas/${f}`),
  ];
  const lines = [];
  for (const rel of summed) lines.push(`${await sha256File(rel)}  ${rel}`);
  await writeFile(path.join(ROOT, "evidence", "SHA-256SUMS"), `${lines.join("\n")}\n`);
  await writeFile(
    path.join(ROOT, "evidence", "README.md"),
    `# Mandate evidence bundle\n\n` +
      `Offline copies for checking the real case and the format without trusting the website.\n\n` +
      `- \`mandate-case-bundle.json\`: case record, pins, samples and ${cases.length} conformance vectors.\n` +
      `- \`SHA-256SUMS\`: hashes of the bundle and published data files.\n` +
      `- \`../vectors/mandate-v1.json\`: the vectors on their own.\n` +
      `- \`../schemas/\`: JSON Schema files for mandates, acknowledgements, receipts, permits and revocation lists.\n\n` +
      `Verify from the repo root:\n\n` +
      `\`\`\`shell\n` +
      `node tools/verify.mjs\n` +
      `node tools/verify.mjs --bundle evidence/mandate-case-bundle.json\n` +
      `\`\`\`\n\n` +
      `The bundle is checked at the case snapshot time (\`${CASE.snapshotAt}\`), so the historical validity of the case does not depend on today's date.\n`,
  );

  console.log(JSON.stringify({
    extraSamples: extraSamples.map((s) => s.id),
    vectors: cases.length,
    vectorResults: `${check.filter((r) => r.pass).length}/${check.length}`,
    bundleChecks: bundle.checks,
    evidenceSummed: summed.length,
  }, null, 2));
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
