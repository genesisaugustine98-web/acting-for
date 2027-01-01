// Mandate — mandate and acknowledgement format.
//
// A mandate is a small JSON document a person (the principal) signs with a key that
// stays in their browser. It says which agent may do what, where, and until when.
// Code checks the signature, scope and dates. The model only explains the result.
//
// This module runs in the browser and in Node 22+ (both have WebCrypto). It has no
// dependency on any server and no dependency on the agent runtime.

export const TYPE_MANDATE = "acting-for/mandate";
export const TYPE_ACK = "acting-for/ack";
export const VERSION = 1;
export const MAX_MANDATE_TEXT = 100000;

const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const enc = new TextEncoder();
const dec = new TextDecoder();

/** Base64url text for bytes. */
export function toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Bytes for base64url text. */
export function fromBase64Url(text) {
  const pad = text.length % 4 === 0 ? "" : "=".repeat(4 - (text.length % 4));
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

/** Deterministic JSON: object keys sorted, no spaces. Arrays keep their order. */
export function canonical(value) {
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
}

/** SHA-256 as lower-case hex. Input is text or bytes. */
export async function sha256Hex(input) {
  const data = typeof input === "string" ? enc.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Key thumbprint: SHA-256 over the public EC coordinates, as hex. */
export async function keyFingerprint(jwk) {
  return sha256Hex(canonical({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }));
}

/** Short grouped form of a fingerprint, such as "3f:a1:...". */
export function shortFingerprint(hex, groups = 6) {
  return (hex.match(/.{1,2}/g) || []).slice(0, groups).join(":");
}

/** Generate an ECDSA P-256 key pair as plain JWK objects. */
export async function generateKeyPair() {
  const pair = await crypto.subtle.generateKey(ECDSA, true, ["sign", "verify"]);
  const pub = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const priv = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return {
    publicJwk: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y },
    privateJwk: { kty: priv.kty, crv: priv.crv, x: priv.x, y: priv.y, d: priv.d },
  };
}

/** Sign a JSON object. The signature covers canonical(object) and is base64url. */
export async function signObject(object, privateJwk) {
  const key = await crypto.subtle.importKey("jwk", privateJwk, ECDSA, false, ["sign"]);
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    enc.encode(canonical(object)),
  );
  return toBase64Url(new Uint8Array(signature));
}

/** Check a signature over canonical(object). Never throws. */
export async function verifyObject(object, signature, publicJwk) {
  try {
    const key = await crypto.subtle.importKey("jwk", publicJwk, ECDSA, false, ["verify"]);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      fromBase64Url(signature),
      enc.encode(canonical(object)),
    );
  } catch {
    return false;
  }
}

/** The fields of a mandate, without its signature. */
export function unsignedMandate(fields) {
  return {
    type: TYPE_MANDATE,
    version: VERSION,
    id: fields.id,
    issuedAt: fields.issuedAt,
    principal: {
      label: fields.principalLabel,
      key: fields.principalKey,
    },
    agent: {
      label: fields.agentLabel,
      origin: fields.agentOrigin,
      network: fields.agentNetwork || "",
    },
    scope: {
      actions: [...fields.actions],
      sites: [...fields.sites],
      limits: { ...(fields.limits || {}) },
    },
    notBefore: fields.notBefore || fields.issuedAt,
    expires: fields.expires,
    nonce: fields.nonce || fields.id,
  };
}

/** Sign and return a complete mandate. */
export async function issueMandate(fields, privateJwk) {
  const mandate = unsignedMandate(fields);
  mandate.signature = await signObject(mandate, privateJwk);
  return mandate;
}

/** Hash of the whole mandate, signature included. */
export async function mandateHash(mandate) {
  return sha256Hex(canonical(mandate));
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isHttpUrl(text) {
  try {
    const url = new URL(text);
    return url.protocol === "https:" || url.protocol === "http:";
  } catch {
    return false;
  }
}

function structureReasons(mandate) {
  const reasons = [];
  if (!isPlainObject(mandate)) return ["The text is not a JSON object."];
  if (mandate.type !== TYPE_MANDATE) reasons.push("This is not a Mandate (type must be acting-for/mandate).");
  if (mandate.version !== VERSION) reasons.push(`Unsupported mandate version: ${JSON.stringify(mandate.version)}.`);
  if (typeof mandate.id !== "string" || !mandate.id.trim()) reasons.push("The mandate has no id.");
  if (Number.isNaN(Date.parse(mandate.issuedAt))) reasons.push("The issuedAt date is missing or not a date.");
  if (!isPlainObject(mandate.principal)) reasons.push("The mandate has no principal.");
  else {
    if (typeof mandate.principal.label !== "string" || !mandate.principal.label.trim()) reasons.push("The principal has no label.");
    const key = mandate.principal.key;
    if (!isPlainObject(key) || key.kty !== "EC" || key.crv !== "P-256" || !key.x || !key.y) {
      reasons.push("The principal key is not a P-256 public key.");
    }
  }
  if (!isPlainObject(mandate.agent)) reasons.push("The mandate has no agent.");
  else {
    if (typeof mandate.agent.label !== "string" || !mandate.agent.label.trim()) reasons.push("The agent has no label.");
    if (!isHttpUrl(mandate.agent.origin)) reasons.push("The agent origin is not an http(s) URL.");
  }
  if (!isPlainObject(mandate.scope)) reasons.push("The mandate has no scope.");
  else {
    if (!Array.isArray(mandate.scope.actions) || !mandate.scope.actions.length || mandate.scope.actions.some((a) => typeof a !== "string" || !a.trim())) {
      reasons.push("The scope needs at least one named action.");
    }
    if (!Array.isArray(mandate.scope.sites) || !mandate.scope.sites.length || mandate.scope.sites.some((s) => typeof s !== "string" || !isHttpUrl(s))) {
      reasons.push("The scope needs at least one site, as http(s) URLs.");
    }
    if (mandate.scope.limits !== undefined && !isPlainObject(mandate.scope.limits)) reasons.push("The limits field must be an object.");
  }
  if (Number.isNaN(Date.parse(mandate.notBefore))) reasons.push("The notBefore date is missing or not a date.");
  if (Number.isNaN(Date.parse(mandate.expires))) reasons.push("The expires date is missing or not a date.");
  if (typeof mandate.signature !== "string" || !mandate.signature) reasons.push("The mandate has no signature.");
  return reasons;
}

/**
 * Verify a mandate against the current time, an optional revocation list and an
 * optional request (an action and a site).
 *
 * Verification proves the signature matches the public key carried inside the
 * mandate. That key is self-issued unless the caller also pins an expected
 * fingerprint or mandate hash.
 *
 * :param input: A mandate object, or its JSON text.
 * :param options: {now, revoked: [ids], request: {action, site},
 *   expectedPrincipalFingerprint, expectedMandateHash}.
 * :return: A plain result. valid is true only when every check passes.
 */
export async function verifyMandate(input, options = {}) {
  let mandate = input;
  const reasons = [];
  if (typeof input === "string") {
    if (input.length > MAX_MANDATE_TEXT) {
      return { valid: false, reasons: ["The mandate text is too long."], checks: { structure: false }, mandateId: null };
    }
    try {
      mandate = JSON.parse(input);
    } catch {
      return { valid: false, reasons: ["The text is not valid JSON."], checks: { structure: false }, mandateId: null };
    }
  }
  const bad = structureReasons(mandate);
  if (bad.length) {
    return { valid: false, reasons: bad, checks: { structure: false }, mandateId: isPlainObject(mandate) && typeof mandate.id === "string" ? mandate.id : null };
  }

  const now = options.now instanceof Date ? options.now : new Date(options.now || Date.now());
  const checks = { structure: true, signature: false, notBefore: false, notExpired: false, notRevoked: true, scope: true };

  const { signature, ...unsigned } = mandate;
  checks.signature = await verifyObject(unsigned, signature, mandate.principal.key);
  if (!checks.signature) reasons.push("The signature does not match the mandate text.");

  const notBefore = new Date(mandate.notBefore);
  const expires = new Date(mandate.expires);
  checks.notBefore = now >= notBefore;
  checks.notExpired = now <= expires;
  if (!checks.notBefore) reasons.push(`The mandate is not valid until ${mandate.notBefore}.`);
  if (!checks.notExpired) reasons.push(`The mandate expired on ${mandate.expires}.`);

  const revoked = Array.isArray(options.revoked) ? options.revoked : [];
  if (revoked.includes(mandate.id)) {
    checks.notRevoked = false;
    reasons.push(`The mandate ${mandate.id} was revoked.`);
  }

  const request = options.request || null;
  if (request && request.action && !mandate.scope.actions.includes(request.action)) {
    checks.scope = false;
    reasons.push(`The action "${request.action}" is not in the mandate scope.`);
  }
  if (request && request.site && !mandate.scope.sites.includes(request.site)) {
    checks.scope = false;
    reasons.push(`The site ${request.site} is not in the mandate scope.`);
  }

  const fingerprint = await keyFingerprint(mandate.principal.key);
  const hash = await mandateHash(mandate);

  if (options.expectedPrincipalFingerprint) {
    checks.expectedPrincipal = fingerprint === String(options.expectedPrincipalFingerprint).toLowerCase();
    if (!checks.expectedPrincipal) reasons.push("The principal key does not match the pinned key.");
  }
  if (options.expectedMandateHash) {
    checks.expectedHash = hash === String(options.expectedMandateHash).toLowerCase();
    if (!checks.expectedHash) reasons.push("The mandate hash does not match the pinned mandate.");
  }

  const valid = Object.values(checks).every(Boolean);
  return {
    valid,
    reasons,
    checks,
    mandateId: mandate.id,
    mandateHash: hash,
    issuedAt: mandate.issuedAt,
    expires: mandate.expires,
    principal: { label: mandate.principal.label, fingerprint, fingerprintShort: shortFingerprint(fingerprint) },
    agent: mandate.agent,
    scope: mandate.scope,
  };
}

/**
 * Sign an acknowledgement: the second site agrees it checked a mandate.
 *
 * :param fields: {mandateId, mandateHash, verdict, checks, partnerLabel, at, partnerKey}.
 * :param partnerPrivateJwk: The partner site's signing key.
 * :return: The signed acknowledgement, with the partner public key inside.
 */
export async function issueAck(fields, partnerPrivateJwk) {
  const partnerKey = fields.partnerKey;
  const fingerprint = await keyFingerprint(partnerKey);
  const unsigned = {
    type: TYPE_ACK,
    version: VERSION,
    mandateId: fields.mandateId,
    mandateHash: fields.mandateHash,
    verdict: fields.verdict,
    checks: fields.checks,
    at: fields.at,
    partner: { label: fields.partnerLabel, keyFingerprint: fingerprint },
  };
  const signature = await signObject(unsigned, partnerPrivateJwk);
  return { ...unsigned, signature, partnerKey };
}

/** Verify an acknowledgement. Never throws. */
export async function verifyAck(ack, options = {}) {
  const reasons = [];
  if (!isPlainObject(ack)) return { valid: false, reasons: ["The acknowledgement is not an object."] };
  if (ack.type !== TYPE_ACK) reasons.push("This is not a Mandate acknowledgement.");
  if (ack.version !== VERSION) reasons.push("Unsupported acknowledgement version.");
  if (typeof ack.mandateId !== "string" || !ack.mandateId) reasons.push("The acknowledgement has no mandate id.");
  if (typeof ack.mandateHash !== "string" || !ack.mandateHash) reasons.push("The acknowledgement has no mandate hash.");
  if (typeof ack.signature !== "string" || !ack.signature) reasons.push("The acknowledgement has no signature.");
  if (!isPlainObject(ack.partnerKey)) reasons.push("The acknowledgement has no partner key.");
  if (reasons.length) return { valid: false, reasons };
  const { signature, partnerKey, ...unsigned } = ack;
  if (ack.partner?.keyFingerprint) {
    const actual = await keyFingerprint(partnerKey);
    if (actual !== ack.partner.keyFingerprint) reasons.push("The partner key fingerprint does not match the key.");
  }
  if (options.expectedPartnerFingerprint) {
    const actualFingerprint = await keyFingerprint(partnerKey);
    if (actualFingerprint !== String(options.expectedPartnerFingerprint).toLowerCase()) {
      reasons.push("The partner key does not match the pinned key.");
    }
  }
  const ok = await verifyObject(unsigned, signature, partnerKey);
  if (!ok) reasons.push("The partner signature does not match the acknowledgement.");
  if (options.mandateHash && options.mandateHash !== ack.mandateHash) reasons.push("The acknowledgement is for a different mandate.");
  if (options.mandateId && options.mandateId !== ack.mandateId) reasons.push("The acknowledgement is for a different mandate id.");
  return { valid: reasons.length === 0, reasons };
}

/** Hash of a receipt body (everything except its own hash field). */
export async function hashReceipt(receipt) {
  const { hash, ...body } = receipt;
  return sha256Hex(canonical(body));
}

/**
 * Verify a hash-linked receipt chain. Each receipt names the hash before it.
 *
 * :param receipts: Receipts in order, seq 1..n.
 * :return: {ok, reasons, root, count}.
 */
export async function verifyReceiptChain(receipts) {
  if (!Array.isArray(receipts) || !receipts.length) {
    return { ok: false, reasons: ["The receipt list is empty."], root: null, count: 0 };
  }
  const reasons = [];
  let prev = "genesis";
  for (let i = 0; i < receipts.length; i += 1) {
    const r = receipts[i];
    if (!isPlainObject(r)) {
      reasons.push(`Receipt ${i + 1} is not an object.`);
      break;
    }
    if (r.seq !== i + 1) reasons.push(`Receipt ${i + 1} has seq ${JSON.stringify(r.seq)}.`);
    if (r.prev !== prev) reasons.push(`Receipt ${i + 1} does not point to the hash before it.`);
    const actual = await hashReceipt(r);
    if (r.hash !== actual) reasons.push(`Receipt ${i + 1} does not match its own hash.`);
    prev = actual;
  }
  return { ok: reasons.length === 0, reasons, root: prev, count: receipts.length };
}

/** Parse the comma-separated lists the page forms use. */
export function splitList(text) {
  return String(text || "").split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
}
