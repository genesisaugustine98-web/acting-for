// Structural rules in js/mandate.js: a signed mandate must still name a site and
// a valid issuance date. Run: node --test "tests/*.test.mjs"
import assert from "node:assert/strict";
import test from "node:test";
import { generateKeyPair, issueMandate, verifyMandate } from "../js/mandate.js";

const NOW = "2027-01-01T09:30:00Z";

async function signed(fields) {
  const { publicJwk, privateJwk } = await generateKeyPair();
  return issueMandate(
    {
      id: "AF-2027-01-01-TEST01",
      issuedAt: "2027-01-01T09:00:00Z",
      notBefore: "2027-01-01T09:00:00Z",
      expires: "2027-01-08T09:00:00Z",
      principalLabel: "Ada",
      principalKey: publicJwk,
      agentLabel: "Helper",
      agentOrigin: "https://helper.example",
      actions: ["read_public_facts"],
      sites: ["https://example.org"],
      limits: { maxPayments: 0 },
      nonce: "AF-2027-01-01-TEST01",
      ...fields,
    },
    privateJwk,
  );
}

test("a well-formed mandate verifies", async () => {
  const result = await verifyMandate(await signed({}), { now: NOW });
  assert.equal(result.valid, true, result.reasons.join(" "));
});

test("an empty sites list is not valid, even when signed", async () => {
  const result = await verifyMandate(await signed({ sites: [] }), { now: NOW });
  assert.equal(result.valid, false);
  assert.ok(result.reasons.some((r) => r.includes("at least one site")), result.reasons.join(" "));
});

test("a missing or invalid issuedAt is not valid, even when signed", async () => {
  for (const issuedAt of ["not a date", null]) {
    const result = await verifyMandate(await signed({ issuedAt }), { now: NOW });
    assert.equal(result.valid, false, `issuedAt ${issuedAt} was accepted.`);
    assert.ok(result.reasons.some((r) => r.includes("issuedAt")), result.reasons.join(" "));
  }
});
