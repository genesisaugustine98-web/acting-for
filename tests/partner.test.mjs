// Checks the Koodanga Counterparty Desk: the second origin's check, countersign and
// shared bridge read. Run: node --test "tests/*.test.mjs"
// These tests use the desk's real code and keys made in memory. They call no network.
import assert from "node:assert/strict";
import test from "node:test";
import { CounterpartyDesk } from "../partner/js/partner.js";
import { generateKeyPair, mandateHash, verifyAck } from "../partner/js/mandate.js";
import { CASE } from "../js/case-data.js";
import { SAMPLES } from "../js/samples.js";

const CLOCK = "2027-01-01T09:30:00Z";
const SAMPLES_BY_ID = Object.fromEntries(SAMPLES.map((s) => [s.id, s]));

class PartnerTest {
  static async desk() {
    const pair = await generateKeyPair();
    return new CounterpartyDesk({ clock: CLOCK, keyPair: pair });
  }

  // 1. A valid mandate gets a countersign that verifies against the desk's key.
  static async testValidCaseIsCountersigned() {
    const desk = await PartnerTest.desk();
    const result = await desk.check({ mandate: JSON.stringify(CASE.mandate) });
    assert.equal(result.ok, true, result.reasons.join(" "));
    assert.equal(result.verdict, "valid", result.reasons.join(" "));
    assert.equal(result.mandateId, "AF-2027-01-01-001");
    assert.equal(result.partner.label, "Koodanga Counterparty Desk");
    assert.match(result.partner.keyFingerprint, /^[0-9a-f]{64}$/);
    assert.match(result.partner.keyFingerprintShort, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/);
    assert.ok(result.ack, "No acknowledgement was made.");
    assert.equal(result.ack.type, "acting-for/ack");
    assert.equal(result.ack.version, 1);
    assert.equal(result.ack.mandateId, "AF-2027-01-01-001");
    assert.equal(result.ack.at, "2027-01-01T09:30:00.000Z");
    assert.equal(result.ack.partner.label, "Koodanga Counterparty Desk");
    assert.equal(result.ack.partner.keyFingerprint, result.partner.keyFingerprint);
    assert.deepEqual(result.ack.checks, {
      structure: true,
      signature: true,
      notBefore: true,
      notExpired: true,
      notRevoked: true,
      scope: true,
    });
    const hash = await mandateHash(CASE.mandate);
    assert.equal(result.ack.mandateHash, hash);
    const verified = await verifyAck(result.ack, { mandateHash: hash, mandateId: "AF-2027-01-01-001" });
    assert.equal(verified.valid, true, verified.reasons.join(" "));
    // The acknowledgement is bound to this mandate, not another.
    const other = await verifyAck(result.ack, { mandateHash: "0".repeat(64) });
    assert.equal(other.valid, false);
    // A tampered acknowledgement fails.
    const tampered = { ...result.ack, at: "2027-01-01T10:00:00.000Z" };
    const tamperedCheck = await verifyAck(tampered);
    assert.equal(tamperedCheck.valid, false);
  }

  // 2. An expired mandate and a tampered mandate get no countersign.
  static async testInvalidMandatesGetNoCountersign() {
    const desk = await PartnerTest.desk();
    const expired = await desk.check({ mandate: JSON.stringify(SAMPLES_BY_ID.expired.mandate) });
    assert.equal(expired.ok, true);
    assert.equal(expired.verdict, "not_valid");
    assert.equal(expired.ack, null);
    assert.ok(expired.reasons.some((r) => r.includes("expired")));
    const tampered = await desk.check({ mandate: JSON.stringify(SAMPLES_BY_ID.tampered.mandate) });
    assert.equal(tampered.verdict, "not_valid");
    assert.equal(tampered.ack, null);
    assert.ok(tampered.reasons.some((r) => r.includes("signature")));
    const garbage = await desk.check({ mandate: "not json" });
    assert.equal(garbage.ok, true);
    assert.equal(garbage.verdict, "not_valid");
    assert.equal(garbage.ack, null);
    const none = await desk.check({});
    assert.equal(none.ok, false);
    assert.equal(none.field, "mandate");
  }

  // 3. The same desk keeps one key: two checks give the same fingerprint.
  static async testSameKeyBetweenChecks() {
    const desk = await PartnerTest.desk();
    const first = await desk.check({ mandate: JSON.stringify(CASE.mandate) });
    const second = await desk.check({ mandate: JSON.stringify(CASE.mandate) });
    assert.equal(first.partner.keyFingerprint, second.partner.keyFingerprint);
    assert.deepEqual(first.partner.key, second.partner.key);
  }

  // 4. The bridge shares one public read with every site, and it returns a verifiable ack.
  static async testBridgeAction() {
    const { registerActions } = await import("../partner/bridge/bridge-actions.js");
    const defs = [];
    registerActions({ register: (def) => defs.push(def) });
    assert.equal(defs.length, 1);
    const def = defs[0];
    assert.equal(def.name, "counterparty_check");
    assert.equal(def.effect, "read");
    assert.equal(def.availability, "bridge");
    assert.deepEqual(def.callerOrigins, ["*"]);
    assert.equal(def.inputSchema.additionalProperties, false);
    assert.deepEqual(Object.keys(def.inputSchema.properties).sort(), ["case", "mandate"]);
    const result = await def.execute({ mandate: JSON.stringify(CASE.mandate) });
    assert.equal(result.ok, true);
    assert.equal(result.verdict, "valid", result.reasons.join(" "));
    assert.ok(result.ack);
    const verified = await verifyAck(result.ack, {
      mandateHash: await mandateHash(CASE.mandate),
      mandateId: "AF-2027-01-01-001",
    });
    assert.equal(verified.valid, true, verified.reasons.join(" "));
  }
}

test("a valid case mandate gets a verifiable countersign", () => PartnerTest.testValidCaseIsCountersigned());
test("invalid mandates get no countersign", () => PartnerTest.testInvalidMandatesGetNoCountersign());
test("the desk keeps one key between checks", () => PartnerTest.testSameKeyBetweenChecks());
test("the bridge shares the public read with every site", () => PartnerTest.testBridgeAction());
