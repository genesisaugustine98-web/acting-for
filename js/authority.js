// Mandate — point-of-action enforcement helpers.
//
// verifyMandate checks a signature, dates, scope and revocation. This module adds
// deterministic checks a gateway can run before an agent's tool call: concrete limit
// counters, optional payment amounts, request expiry and single-use nonces. It does
// not call a model and does not mutate the caller's ledger; the caller decides how to
// persist usage and records.

import { canonical, sha256Hex, verifyMandate } from "./mandate.js";

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function limitName(key) {
  return `max${key.slice(0, 1).toUpperCase()}${key.slice(1)}`;
}

/**
 * Decide whether one concrete request is inside a mandate, and why.
 *
 * :param input: A mandate object or its JSON text.
 * :param request: {action, site, amount?, usage?: {writes: 1}, method?, nonce?, expiresAt?}.
 * :param options: {now, revoked, revocationList, requireFreshRevocations, ledger: {used},
 *   seenNonces, expectedPrincipalFingerprint, expectedMandateHash}.
 * :return: {allowed, verdict, reasons, checks, mandateId, mandateHash, requestDigest}.
 */
export async function authorizeRequest(input, request, options = {}) {
  const now = options.now instanceof Date ? options.now : new Date(options.now || Date.now());
  const req = isPlainObject(request) ? request : {};
  const verify = await verifyMandate(input, {
    now,
    revoked: options.revoked,
    revocationList: options.revocationList,
    requireFreshRevocations: options.requireFreshRevocations,
    expectedRevocationIssuerFingerprint: options.expectedRevocationIssuerFingerprint,
    expectedPrincipalFingerprint: options.expectedPrincipalFingerprint,
    expectedMandateHash: options.expectedMandateHash,
    request: { action: req.action, site: req.site },
  });

  const reasons = [...verify.reasons];
  const checks = { ...verify.checks, limits: true, expiry: true, replay: true };
  const limits = verify.scope?.limits && isPlainObject(verify.scope.limits) ? verify.scope.limits : {};
  const used = options.ledger?.used && isPlainObject(options.ledger.used) ? options.ledger.used : {};

  if (req.amount !== undefined) {
    const amount = Number(req.amount);
    if (!Number.isFinite(amount) || amount < 0) {
      checks.limits = false;
      reasons.push("The request amount is not a valid non-negative number.");
    } else if (limits.maxAmount === undefined) {
      checks.limits = false;
      reasons.push("The mandate has no maxAmount limit, so it does not allow an amount.");
    } else if (typeof limits.maxAmount !== "number" || amount > limits.maxAmount) {
      checks.limits = false;
      reasons.push(`The amount ${amount} exceeds the mandate maxAmount of ${limits.maxAmount}.`);
    }
  }

  if (req.usage !== undefined) {
    if (!isPlainObject(req.usage)) {
      checks.limits = false;
      reasons.push("The request usage must be an object of counters.");
    } else {
      for (const [key, rawCount] of Object.entries(req.usage)) {
        const count = Number(rawCount);
        if (!Number.isFinite(count) || count < 0) {
          checks.limits = false;
          reasons.push(`The usage count for "${key}" is not a valid non-negative number.`);
          continue;
        }
        const name = limitName(key);
        if (typeof limits[name] !== "number") {
          checks.limits = false;
          reasons.push(`The mandate has no ${name} limit, so it does not allow "${key}" usage.`);
          continue;
        }
        const before = Number(used[key] || 0);
        if (before + count > limits[name]) {
          checks.limits = false;
          reasons.push(`The request would use ${before + count} ${key}, above the mandate limit of ${limits[name]}.`);
        }
      }
    }
  }

  if (req.method !== undefined) {
    if (!Array.isArray(limits.allowedMethods) || !limits.allowedMethods.includes(req.method)) {
      checks.limits = false;
      reasons.push(`The method "${req.method}" is not allowed by the mandate.`);
    }
  }

  if (req.expiresAt !== undefined) {
    const expires = new Date(req.expiresAt);
    if (Number.isNaN(expires.getTime()) || now > expires) {
      checks.expiry = false;
      reasons.push("The action request has expired.");
    }
  }

  if (req.nonce !== undefined && Array.isArray(options.seenNonces) && options.seenNonces.includes(req.nonce)) {
    checks.replay = false;
    reasons.push("The action request nonce has already been used.");
  }

  let requestDigest = null;
  try {
    requestDigest = await sha256Hex(canonical(req));
  } catch {
    requestDigest = null;
  }

  const allowed = verify.valid && reasons.length === 0 && Object.values(checks).every(Boolean);
  return {
    allowed,
    verdict: allowed ? "allow" : "deny",
    reasons,
    checks,
    anchor: verify.anchor || "embedded",
    mandateId: verify.mandateId || null,
    mandateHash: verify.mandateHash || null,
    requestDigest,
  };
}
