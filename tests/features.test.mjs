// Checks the added proof artifacts: conformance vectors, offline bundle, point-of-action
// limits, delegation chains, action permits, signed revocation lists, instruction binding
// and the example gateway. No network, no model calls.
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import test from "node:test";
import { authorizeRequest } from "../js/authority.js";
import { CASE } from "../js/case-data.js";
import { EXTRA_SAMPLES } from "../js/extra-samples.js";
import { SAMPLES } from "../js/samples.js";
import {
  generateKeyPair,
  issueAck,
  issueDelegatedMandate,
  issueMandate,
  issuePermit,
  issueRevocationList,
  keyFingerprint,
  mandateHash,
  sha256Hex,
  verifyMandate,
  verifyMandateChain,
  verifyPermit,
  verifyRevocationList,
} from "../js/mandate.js";
import { createGateway } from "../examples/tool-gateway.mjs";
import { runVectors } from "../tools/vector-runner.mjs";

const T0 = "2027-01-01T09:00:00Z";
const NOW = new Date("2027-01-01T09:30:00Z");
const readJson = async (rel) => JSON.parse(await readFile(new URL(`../${rel}`, import.meta.url), "utf8"));

test("conformance vectors all pass", async () => {
  const vectors = await readJson("vectors/mandate-v1.json");
  const results = await runVectors(vectors);
  assert.ok(results.length >= 50);
  const failed = results.filter((r) => !r.pass);
  assert.deepEqual(failed.map((f) => `${f.id}: ${f.problems.join("; ")}`), []);
});

test("offline bundle and checksums verify", async () => {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  const run = promisify(execFile);
  const { stdout } = await run(process.execPath, ["tools/verify.mjs", "--bundle", "evidence/mandate-case-bundle.json"], {
    cwd: new URL("..", import.meta.url),
  });
  assert.match(stdout, /Bundle .*: PASS/);
  assert.match(stdout, /PASS\s*$/);
});

test("schemas parse and cover the documents", async () => {
  const files = (await readdir(new URL("../schemas", import.meta.url))).filter((f) => f.endsWith(".json"));
  assert.ok(files.length >= 5);
  for (const file of files) {
    const schema = await readJson(`schemas/${file}`);
    assert.equal(schema.type, "object");
    assert.ok(Array.isArray(schema.required) && schema.required.length > 0);
  }
  const mandateSchema = await readJson("schemas/mandate-v1.schema.json");
  assert.ok(mandateSchema.properties.instructionsHash);
  assert.ok(mandateSchema.properties.parent);
  assert.ok(mandateSchema.properties.agent.properties.key);
});

test("authorizeRequest enforces concrete limits and replays", async () => {
  const valid = SAMPLES.find((s) => s.id === "valid").mandate;
  const allowed = await authorizeRequest(valid, { action: "record_receipt", site: "https://example.org", usage: { writes: 1 }, nonce: "n1" }, {
    now: NOW,
    ledger: { used: { writes: 0 } },
  });
  assert.equal(allowed.allowed, true, allowed.reasons.join(" "));
  const over = await authorizeRequest(valid, { action: "record_receipt", site: "https://example.org", usage: { writes: 1 } }, {
    now: NOW,
    ledger: { used: { writes: 1 } },
  });
  assert.equal(over.allowed, false);
  assert.equal(over.checks.limits, false);
  const unknown = await authorizeRequest(valid, { action: "record_receipt", site: "https://example.org", usage: { calls: 1 } }, { now: NOW });
  assert.equal(unknown.allowed, false, "a limit the mandate does not have must not silently allow usage");
  const replayed = await authorizeRequest(valid, { action: "record_receipt", site: "https://example.org", nonce: "n1" }, {
    now: NOW,
    seenNonces: ["n1"],
  });
  assert.equal(replayed.allowed, false);
  assert.equal(replayed.checks.replay, false);
  const expired = await authorizeRequest(valid, { action: "record_receipt", site: "https://example.org", expiresAt: "2027-01-01T09:10:00Z" }, { now: NOW });
  assert.equal(expired.allowed, false);
  assert.equal(expired.checks.expiry, false);
});

test("example gateway enforces limits over HTTP and records allowed usage", async () => {
  const bundle = await readJson("evidence/mandate-case-bundle.json");
  const gateway = createGateway({
    mandate: bundle.case.mandate,
    now: () => new Date(bundle.verifyAt),
    expectedPrincipalFingerprint: bundle.casePins.principalFingerprint,
    expectedMandateHash: bundle.casePins.mandateHash,
  });
  const server = gateway.server();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/action`;
  const post = async (body) => {
    const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  try {
    const ok = await post({ action: "submit_eval_rows", site: "https://devnode.telegraphprotocol.com", usage: { batches: 1 } });
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.allowed, true);
    assert.equal(ok.body.anchor, "pinned");
    assert.equal(ok.body.used.batches, 1);
    const badSite = await post({ action: "submit_eval_rows", site: "https://evil.example", usage: { batches: 1 } });
    assert.equal(badSite.status, 403);
    assert.equal(badSite.body.allowed, false);
    const payment = await post({ action: "submit_eval_rows", site: "https://devnode.telegraphprotocol.com", usage: { payments: 1 } });
    assert.equal(payment.status, 403);
    const amount = await post({ action: "submit_eval_rows", site: "https://devnode.telegraphprotocol.com", amount: 5 });
    assert.equal(amount.status, 403);
    const tooMany = await post({ action: "submit_eval_rows", site: "https://devnode.telegraphprotocol.com", usage: { batches: 33 } });
    assert.equal(tooMany.status, 403);
    assert.equal(tooMany.body.allowed, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("delegation chain narrows, catches widening, and rejects re-signing tricks", async () => {
  const rootKey = await generateKeyPair();
  const orch = await generateKeyPair();
  const sub = await generateKeyPair();
  const root = await issueMandate(
    {
      id: "T-ROOT",
      issuedAt: T0,
      expires: "2027-01-20T00:00:00Z",
      principalLabel: "Test principal",
      principalKey: rootKey.publicJwk,
      agentLabel: "Orchestrator",
      agentOrigin: "https://orch.example",
      agentKey: orch.publicJwk,
      actions: ["read", "write"],
      sites: ["https://example.org"],
      limits: { maxWrites: 2, allowedMethods: ["GET", "POST"] },
    },
    rootKey.privateJwk,
  );
  const child = await issueDelegatedMandate(
    {
      id: "T-CHILD",
      issuedAt: T0,
      expires: "2027-01-10T00:00:00Z",
      agentLabel: "Sub",
      agentOrigin: "https://sub.example",
      agentKey: sub.publicJwk,
      actions: ["read"],
      sites: ["https://example.org"],
      limits: { maxWrites: 1, allowedMethods: ["GET"] },
    },
    root,
    orch.privateJwk,
  );
  const ok = await verifyMandateChain([root, child], {
    now: NOW,
    expectedPrincipalFingerprint: await keyFingerprint(rootKey.publicJwk),
    expectedMandateHash: await mandateHash(root),
  });
  assert.equal(ok.valid, true, ok.reasons.join(" "));
  assert.equal(ok.anchor, "pinned");
  assert.equal(ok.links.length, 2);

  const widened = await issueDelegatedMandate(
    {
      id: "T-CHILD-WIDE",
      issuedAt: T0,
      expires: "2027-01-25T00:00:00Z",
      agentLabel: "Sub2",
      agentOrigin: "https://sub.example",
      agentKey: sub.publicJwk,
      actions: ["read", "delete"],
      sites: ["https://example.org"],
      limits: { maxWrites: 3 },
    },
    root,
    orch.privateJwk,
  );
  const bad = await verifyMandateChain([root, widened], { now: NOW });
  assert.equal(bad.valid, false);
  assert.equal(bad.checks.attenuation, false);
  assert.ok(bad.reasons.some((r) => r.includes("delete")));

  const revoked = await verifyMandateChain([root, child], { now: NOW, revoked: [root.id] });
  assert.equal(revoked.valid, false);
  assert.equal(revoked.checks.revocations, false);
  const deep = await verifyMandateChain([root, child], { now: NOW, maxDepth: 0 });
  assert.equal(deep.valid, false);
  assert.equal(deep.checks.depth, false);

  // A child signed by the principal's key instead of the parent agent key fails.
  const forgedChild = await issueDelegatedMandate(
    {
      id: "T-CHILD-FORGED",
      issuedAt: T0,
      expires: "2027-01-10T00:00:00Z",
      agentLabel: "Sub3",
      agentOrigin: "https://sub.example",
      agentKey: sub.publicJwk,
      actions: ["read"],
      sites: ["https://example.org"],
      limits: { maxWrites: 1 },
    },
    root,
    rootKey.privateJwk,
  );
  const forged = await verifyMandateChain([root, forgedChild], { now: NOW });
  assert.equal(forged.valid, false);
  assert.equal(forged.checks.signatures, false);
});

test("action permits bind one request and reject substitution and replay", async () => {
  const partner = await generateKeyPair();
  const caseHash = await mandateHash(CASE.mandate);
  const request = { action: "submit_eval_rows", site: "https://devnode.telegraphprotocol.com", args: { batch: 1 }, nonce: "n-1", expiresAt: "2027-01-01T10:00:00Z" };
  const permit = await issuePermit(
    { mandateId: CASE.mandate.id, mandateHash: caseHash, request, issuedAt: T0, partnerLabel: "Test desk", partnerKey: partner.publicJwk },
    partner.privateJwk,
  );
  const good = await verifyPermit(permit, { now: NOW, request, mandateHash: caseHash, mandateId: CASE.mandate.id });
  assert.equal(good.valid, true, good.reasons.join(" "));
  const substituted = await verifyPermit(permit, { now: NOW, request: { ...request, args: { batch: 2 } } });
  assert.equal(substituted.valid, false);
  assert.equal(substituted.checks.requestMatches, false);
  const replayed = await verifyPermit(permit, { now: NOW, request, seenNonces: ["n-1"] });
  assert.equal(replayed.valid, false);
  assert.equal(replayed.checks.notReplayed, false);
  const late = await verifyPermit(permit, { now: new Date("2027-01-01T10:00:01Z"), request });
  assert.equal(late.valid, false);
  assert.equal(late.checks.notExpired, false);
  const pinned = await verifyPermit(permit, { now: NOW, request, expectedPartnerFingerprint: await keyFingerprint(partner.publicJwk) });
  assert.equal(pinned.valid, true);
});

test("signed revocation lists check signature, issuer pin and freshness", async () => {
  const issuer = await generateKeyPair();
  const list = await issueRevocationList(
    {
      issuerLabel: "Test status issuer",
      issuerKey: issuer.publicJwk,
      issuedAt: T0,
      expiresAt: "2027-01-01T10:00:00Z",
      entries: [{ id: "T-X", revokedAt: T0 }],
    },
    issuer.privateJwk,
  );
  const good = await verifyRevocationList(list, { now: NOW, requireFresh: true, expectedIssuerFingerprint: await keyFingerprint(issuer.publicJwk) });
  assert.equal(good.valid, true, good.reasons.join(" "));
  assert.equal(good.fresh, true);
  const stale = await verifyRevocationList(list, { now: new Date("2027-01-01T10:00:01Z"), requireFresh: true });
  assert.equal(stale.valid, false);
  assert.equal(stale.fresh, false);
  const tampered = { ...list, entries: [{ id: "T-Y", revokedAt: T0 }] };
  const bad = await verifyRevocationList(tampered, { now: NOW });
  assert.equal(bad.valid, false);
  assert.equal(bad.checks.signature, false);
  const wrongIssuer = await verifyRevocationList(list, { now: NOW, expectedIssuerFingerprint: "0".repeat(64) });
  assert.equal(wrongIssuer.valid, false);
});

test("instruction binding reports match, mismatch and not supplied; never silently passes a required check", async () => {
  const pair = await generateKeyPair();
  const text = "Only read example.org.";
  const mandate = await issueMandate(
    {
      id: "T-INST",
      issuedAt: T0,
      expires: "2027-01-20T00:00:00Z",
      principalLabel: "Test principal",
      principalKey: pair.publicJwk,
      agentLabel: "Agent",
      agentOrigin: "https://agent.example",
      actions: ["read_public_facts"],
      sites: ["https://example.org"],
      instructionsHash: await sha256Hex(text),
    },
    pair.privateJwk,
  );
  const matched = await verifyMandate(mandate, { now: NOW, instructions: text, requireInstructions: true });
  assert.equal(matched.valid, true);
  assert.equal(matched.instructions.status, "match");
  const drifted = await verifyMandate(mandate, { now: NOW, instructions: "Something else", requireInstructions: true });
  assert.equal(drifted.valid, false);
  assert.equal(drifted.instructions.status, "mismatch");
  const missing = await verifyMandate(mandate, { now: NOW, requireInstructions: true });
  assert.equal(missing.valid, false);
  assert.equal(missing.instructions.status, "not_supplied");
  const skipped = await verifyMandate(mandate, { now: NOW });
  assert.equal(skipped.valid, true);
  assert.equal(skipped.instructions.status, "not_supplied");
});

test("extra samples are additive and leave the original three intact", async () => {
  assert.deepEqual(SAMPLES.map((s) => s.id), ["valid", "expired", "tampered"]);
  assert.deepEqual(EXTRA_SAMPLES.map((s) => s.id), ["delegated", "delegated-widened", "instructions", "instructions-drift"]);
  const now = new Date("2027-01-01T09:30:00Z");
  const delegated = EXTRA_SAMPLES.find((s) => s.id === "delegated");
  const delegatedResult = await verifyMandateChain(delegated.chain, { now });
  assert.equal(delegatedResult.valid, true, delegatedResult.reasons.join(" "));
  const widened = EXTRA_SAMPLES.find((s) => s.id === "delegated-widened");
  const widenedResult = await verifyMandateChain(widened.chain, { now });
  assert.equal(widenedResult.valid, false);
  const instructions = EXTRA_SAMPLES.find((s) => s.id === "instructions");
  const match = await verifyMandate(instructions.mandate, { now, instructions: instructions.instructions, requireInstructions: true });
  assert.equal(match.valid, true);
  const drift = EXTRA_SAMPLES.find((s) => s.id === "instructions-drift");
  const mismatch = await verifyMandate(drift.mandate, { now, instructions: drift.verifyInstructions, requireInstructions: true });
  assert.equal(mismatch.valid, false);
});

test("ack checks keep the original key set for the unpinned case", async () => {
  const pair = await generateKeyPair();
  const caseHash = await mandateHash(CASE.mandate);
  const checks = { structure: true, signature: true, notBefore: true, notExpired: true, notRevoked: true, scope: true };
  const ack = await issueAck(
    { mandateId: CASE.mandate.id, mandateHash: caseHash, verdict: "valid", checks, partnerLabel: "Desk", at: T0, partnerKey: pair.publicJwk },
    pair.privateJwk,
  );
  assert.deepEqual(Object.keys(ack.checks), Object.keys(checks));
});
