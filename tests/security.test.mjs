// Checks the trust anchors: the real case is pinned by key fingerprint and mandate
// hash on both origins, acknowledgements can be pinned to a partner key, and pasted
// mandate text is bounded. Calls no network.
import assert from "node:assert/strict";
import test from "node:test";
import { CASE } from "../js/case-data.js";
import {
  MAX_MANDATE_TEXT,
  generateKeyPair,
  keyFingerprint,
  mandateHash,
  signObject,
  verifyAck,
  verifyMandate,
} from "../js/mandate.js";
import { CASE_PINS } from "../js/app.js";
import { CounterpartyDesk } from "../partner/js/partner.js";

async function swappedCaseMandate() {
  const pair = await generateKeyPair();
  const { signature, ...unsigned } = CASE.mandate;
  const swapped = { ...unsigned, principal: { ...unsigned.principal, key: pair.publicJwk } };
  swapped.signature = await signObject(swapped, pair.privateJwk);
  return swapped;
}

class SecurityTest {
  static async testCasePinsPass() {
    const result = await verifyMandate(CASE.mandate, {
      now: new Date("2027-01-01T12:00:00Z"),
      expectedPrincipalFingerprint: CASE_PINS.principalFingerprint,
      expectedMandateHash: CASE_PINS.mandateHash,
    });
    assert.equal(result.valid, true, result.reasons.join(" "));
    assert.equal(result.checks.expectedPrincipal, true);
    assert.equal(result.checks.expectedHash, true);
    assert.equal(result.principal.fingerprint, CASE_PINS.principalFingerprint);
    assert.equal(await mandateHash(CASE.mandate), CASE_PINS.mandateHash);
  }

  static async testSwappedKeyFailsPins() {
    const fake = await swappedCaseMandate();
    const unpinned = await verifyMandate(fake, { now: new Date("2027-01-01T12:00:00Z") });
    assert.equal(unpinned.valid, true, "The fake is self-consistent, which is why pinning matters.");
    const pinned = await verifyMandate(fake, {
      now: new Date("2027-01-01T12:00:00Z"),
      expectedPrincipalFingerprint: CASE_PINS.principalFingerprint,
      expectedMandateHash: CASE_PINS.mandateHash,
    });
    assert.equal(pinned.valid, false);
    assert.ok(pinned.reasons.some((r) => r.includes("pinned key")));
    assert.ok(pinned.reasons.some((r) => r.includes("pinned mandate")));
  }

  static async testDeskRejectsSwappedCaseFile() {
    const fake = await swappedCaseMandate();
    const original = globalThis.fetch;
    globalThis.fetch = async () => new Response(JSON.stringify({ mandate: fake }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
    try {
      const desk = new CounterpartyDesk({ clock: "2027-01-01T09:30:00Z", keyPair: await generateKeyPair() });
      const result = await desk.check({ case: true });
      assert.equal(result.ok, true);
      assert.equal(result.verdict, "not_valid");
      assert.equal(result.ack, null);
      assert.ok(result.reasons.some((r) => r.includes("pinned")));
    } finally {
      globalThis.fetch = original;
    }
  }

  static async testAckPinAndTextLimit() {
    const pair = await generateKeyPair();
    const desk = new CounterpartyDesk({ clock: "2027-01-01T09:30:00Z", keyPair: pair });
    const result = await desk.check({ mandate: JSON.stringify(CASE.mandate) });
    assert.equal(result.verdict, "valid");
    const fp = await keyFingerprint(pair.publicJwk);
    const good = await verifyAck(result.ack, { expectedPartnerFingerprint: fp });
    assert.equal(good.valid, true);
    const bad = await verifyAck(result.ack, { expectedPartnerFingerprint: "0".repeat(64) });
    assert.equal(bad.valid, false);
    assert.ok(bad.reasons.some((r) => r.includes("pinned key")));

    const tooLong = await verifyMandate(" ".repeat(MAX_MANDATE_TEXT + 1));
    assert.equal(tooLong.valid, false);
    assert.ok(tooLong.reasons[0].includes("too long"));
  }
}

test("the real case matches its pinned key and hash", () => SecurityTest.testCasePinsPass());
test("a swapped principal key fails the case pins", () => SecurityTest.testSwappedKeyFailsPins());
test("the desk rejects a swapped case file", () => SecurityTest.testDeskRejectsSwappedCaseFile());
test("acknowledgements can be pinned and mandate text is bounded", () => SecurityTest.testAckPinAndTextLimit());
