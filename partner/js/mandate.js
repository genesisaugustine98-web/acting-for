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
export const TYPE_PERMIT = "acting-for/permit";
export const TYPE_REVOCATIONS = "acting-for/revocations";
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
  const agent = {
    label: fields.agentLabel,
    origin: fields.agentOrigin,
    network: fields.agentNetwork || "",
  };
  if (fields.agentKey) agent.key = fields.agentKey;
  const mandate = {
    type: TYPE_MANDATE,
    version: VERSION,
    id: fields.id,
    issuedAt: fields.issuedAt,
    principal: {
      label: fields.principalLabel,
      key: fields.principalKey,
    },
    agent,
    scope: {
      actions: [...fields.actions],
      sites: [...fields.sites],
      limits: { ...(fields.limits || {}) },
    },
    notBefore: fields.notBefore || fields.issuedAt,
    expires: fields.expires,
    nonce: fields.nonce || fields.id,
  };
  if (fields.parent) mandate.parent = { id: fields.parent.id, hash: fields.parent.hash };
  if (fields.instructionsHash) mandate.instructionsHash = fields.instructionsHash;
  return mandate;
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

/**
 * Issue a child mandate signed by the agent named in a parent mandate. The child
 * keeps the parent's principal, names the parent by hash, and may only narrow the
 * parent's scope. verifyMandateChain checks those links and attenuation.
 */
export async function issueDelegatedMandate(fields, parent, signerPrivateJwk) {
  const parentHash = await mandateHash(parent);
  return issueMandate(
    {
      ...fields,
      principalLabel: parent.principal.label,
      principalKey: parent.principal.key,
      parent: { id: parent.id, hash: parentHash },
    },
    signerPrivateJwk,
  );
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
    if (mandate.agent.key !== undefined) {
      const key = mandate.agent.key;
      if (!isPlainObject(key) || key.kty !== "EC" || key.crv !== "P-256" || !key.x || !key.y) {
        reasons.push("The agent key is not a P-256 public key.");
      }
    }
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
  if (mandate.parent !== undefined) {
    if (!isPlainObject(mandate.parent) || typeof mandate.parent.id !== "string" || !mandate.parent.id.trim() || !/^[0-9a-f]{64}$/i.test(String(mandate.parent.hash || ""))) {
      reasons.push("The parent must name a mandate id and a SHA-256 mandate hash.");
    }
  }
  if (mandate.instructionsHash !== undefined && !/^[0-9a-f]{64}$/i.test(String(mandate.instructionsHash))) {
    reasons.push("The instructionsHash must be a SHA-256 hex digest.");
  }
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
 *   expectedPrincipalFingerprint, expectedMandateHash, signerKey,
 *   instructions, requireInstructions, revocationList, requireFreshRevocations}.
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
  const signerKey = options.signerKey || mandate.principal.key;
  checks.signature = await verifyObject(unsigned, signature, signerKey);
  if (!checks.signature) reasons.push("The signature does not match the mandate text.");

  const notBefore = new Date(mandate.notBefore);
  const expires = new Date(mandate.expires);
  checks.notBefore = now >= notBefore;
  checks.notExpired = now <= expires;
  if (!checks.notBefore) reasons.push(`The mandate is not valid until ${mandate.notBefore}.`);
  if (!checks.notExpired) reasons.push(`The mandate expired on ${mandate.expires}.`);

  const revoked = new Set(Array.isArray(options.revoked) ? options.revoked : []);
  if (options.revocationList !== undefined) {
    const listResult = await verifyRevocationList(options.revocationList, {
      now,
      requireFresh: Boolean(options.requireFreshRevocations),
      expectedIssuerFingerprint: options.expectedRevocationIssuerFingerprint,
    });
    if (!listResult.valid) {
      checks.revocations = false;
      for (const reason of listResult.reasons) reasons.push(`Revocation list: ${reason}`);
    } else {
      checks.revocations = true;
      for (const id of listResult.revokedIds) revoked.add(id);
    }
  } else if (options.requireFreshRevocations) {
    checks.revocations = false;
    reasons.push("A fresh signed revocation list is required, but none was supplied.");
  }
  if (revoked.has(mandate.id)) {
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

  let instructions = null;
  if (mandate.instructionsHash) {
    const supplied = options.instructions !== undefined && options.instructions !== null;
    instructions = { boundHash: mandate.instructionsHash, supplied, status: "not_supplied" };
    if (supplied) {
      const actual = await sha256Hex(String(options.instructions));
      const match = actual === String(mandate.instructionsHash).toLowerCase();
      instructions.status = match ? "match" : "mismatch";
      instructions.actualHash = actual;
      checks.instructions = match;
      if (!match) reasons.push("The supplied instructions do not match the instructions hash in the mandate.");
    } else if (options.requireInstructions) {
      checks.instructions = false;
      reasons.push("The mandate binds instructions, but the instructions were not supplied.");
    } else {
      instructions.warning = "Instructions were not supplied; the drift check was skipped.";
    }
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

  let anchor = "embedded";
  const keyPinned = Boolean(options.expectedPrincipalFingerprint);
  const hashPinned = Boolean(options.expectedMandateHash);
  if ((keyPinned && !checks.expectedPrincipal) || (hashPinned && !checks.expectedHash)) anchor = "mismatch";
  else if (keyPinned || hashPinned) anchor = "pinned";

  const valid = Object.values(checks).every(Boolean);
  return {
    valid,
    reasons,
    checks,
    anchor,
    instructions,
    mandateId: mandate.id,
    mandateHash: hash,
    issuedAt: mandate.issuedAt,
    expires: mandate.expires,
    principal: { label: mandate.principal.label, fingerprint, fingerprintShort: shortFingerprint(fingerprint) },
    agent: mandate.agent,
    scope: mandate.scope,
  };
}

function limitReasons(parentLimits, childLimits) {
  const reasons = [];
  const p = isPlainObject(parentLimits) ? parentLimits : {};
  const c = isPlainObject(childLimits) ? childLimits : {};
  for (const key of Object.keys(p)) {
    if (!(key in c)) reasons.push(`The child drops the parent limit "${key}".`);
  }
  for (const key of Object.keys(c)) {
    if (!(key in p)) {
      reasons.push(`The child adds a limit the parent does not have: "${key}".`);
      continue;
    }
    const pv = p[key];
    const cv = c[key];
    if (typeof cv === "number") {
      if (typeof pv !== "number" || !Number.isFinite(cv) || cv > pv) {
        reasons.push(`The child limit "${key}" is looser than the parent limit.`);
      }
    } else if (typeof cv === "boolean") {
      if (typeof pv !== "boolean" || (cv && !pv)) {
        reasons.push(`The child limit "${key}" is looser than the parent limit.`);
      }
    } else if (typeof cv === "string") {
      if (pv !== cv) reasons.push(`The child limit "${key}" is looser than the parent limit.`);
    } else if (Array.isArray(cv)) {
      if (!Array.isArray(pv) || !cv.every((v) => pv.includes(v))) {
        reasons.push(`The child limit "${key}" is not a subset of the parent limit.`);
      }
    } else if (isPlainObject(cv)) {
      if (!isPlainObject(pv)) reasons.push(`The child limit "${key}" is not a subset of the parent limit.`);
      else reasons.push(...limitReasons(pv, cv).map((r) => `${key}: ${r}`));
    } else if (cv === null) {
      if (pv !== null) reasons.push(`The child limit "${key}" is looser than the parent limit.`);
    } else {
      reasons.push(`The child limit "${key}" has an unsupported value.`);
    }
  }
  return reasons;
}

/** Reasons a child mandate's scope widens its parent's scope. Empty when narrowed. */
export function attenuationReasons(parent, child) {
  const reasons = [];
  if (!isPlainObject(parent) || !isPlainObject(child) || !parent.scope || !child.scope) {
    return ["The parent or child scope is missing."];
  }
  for (const action of child.scope.actions || []) {
    if (!(parent.scope.actions || []).includes(action)) {
      reasons.push(`The child adds an action the parent does not have: "${action}".`);
    }
  }
  for (const site of child.scope.sites || []) {
    if (!(parent.scope.sites || []).includes(site)) {
      reasons.push(`The child adds a site the parent does not have: ${site}.`);
    }
  }
  if (Date.parse(child.notBefore) < Date.parse(parent.notBefore)) {
    reasons.push("The child starts before the parent mandate.");
  }
  if (Date.parse(child.expires) > Date.parse(parent.expires)) {
    reasons.push("The child expires after the parent mandate.");
  }
  reasons.push(...limitReasons(parent.scope.limits || {}, child.scope.limits || {}));
  return reasons;
}

/**
 * Verify a root mandate followed by delegated child mandates. Each child must
 * name the parent by hash, keep the same principal, be signed by the parent
 * agent's key, narrow the scope on every axis, and avoid repeating an agent.
 */
export async function verifyMandateChain(chain, options = {}) {
  if (!Array.isArray(chain) || chain.length === 0) {
    return { valid: false, reasons: ["The chain is empty."], checks: { structure: false }, links: [] };
  }
  const reasons = [];
  const checks = {
    structure: true,
    signatures: true,
    dates: true,
    links: true,
    attenuation: true,
    principal: true,
    depth: true,
    revocations: true,
    agents: true,
  };
  const now = options.now instanceof Date ? options.now : new Date(options.now || Date.now());
  const maxDepth = Number.isInteger(options.maxDepth) ? options.maxDepth : 5;
  if (chain.length - 1 > maxDepth) {
    checks.depth = false;
    reasons.push(`The delegation chain is deeper than the allowed ${maxDepth} hops.`);
  }

  const revoked = new Set(Array.isArray(options.revoked) ? options.revoked : []);
  if (options.revocationList !== undefined) {
    const listResult = await verifyRevocationList(options.revocationList, {
      now,
      requireFresh: Boolean(options.requireFreshRevocations),
      expectedIssuerFingerprint: options.expectedRevocationIssuerFingerprint,
    });
    if (!listResult.valid) {
      checks.revocations = false;
      for (const reason of listResult.reasons) reasons.push(`Revocation list: ${reason}`);
    } else {
      for (const id of listResult.revokedIds) revoked.add(id);
    }
  } else if (options.requireFreshRevocations) {
    checks.revocations = false;
    reasons.push("A fresh signed revocation list is required, but none was supplied.");
  }

  const links = [];
  const seenLabels = new Set();
  const seenAgentKeys = new Set();
  let prev = null;
  let prevHash = null;
  let rootResult = null;
  let leafResult = null;

  for (let i = 0; i < chain.length; i += 1) {
    const item = chain[i];
    const linkReasons = [];
    const verifyOptions = { now, revoked: [...revoked] };
    if (i === 0) {
      if (options.expectedPrincipalFingerprint) verifyOptions.expectedPrincipalFingerprint = options.expectedPrincipalFingerprint;
      if (options.expectedMandateHash) verifyOptions.expectedMandateHash = options.expectedMandateHash;
    } else if (prev && prev.agent && prev.agent.key) {
      verifyOptions.signerKey = prev.agent.key;
    } else if (prev) {
      checks.signatures = false;
      linkReasons.push(`The delegating agent ${prev.agent?.label || "in the parent"} has no signing key.`);
      verifyOptions.signerKey = prev.principal ? prev.principal.key : undefined;
    }
    if (i === chain.length - 1) {
      if (options.instructions !== undefined) verifyOptions.instructions = options.instructions;
      if (options.requireInstructions) verifyOptions.requireInstructions = true;
    }

    let res;
    try {
      res = await verifyMandate(item, verifyOptions);
    } catch (error) {
      res = { valid: false, reasons: [String(error?.message || error)], checks: { structure: false } };
    }
    if (res.checks?.structure === false) checks.structure = false;
    if (res.checks?.signature === false) checks.signatures = false;
    if (res.checks?.notBefore === false || res.checks?.notExpired === false) checks.dates = false;
    if (res.checks?.notRevoked === false) checks.revocations = false;
    for (const reason of res.reasons) linkReasons.push(reason);
    if (i === 0) rootResult = res;
    leafResult = res;

    const structurallyValid = res.checks?.structure !== false;
    const parentHashBefore = prevHash;
    let hash = null;
    try {
      hash = structurallyValid ? await mandateHash(item) : null;
    } catch {
      hash = null;
    }

    if (i > 0 && structurallyValid && prev && prev.scope && prev.principal) {
      if (!isPlainObject(item.parent)) {
        checks.links = false;
        linkReasons.push("The delegated mandate has no parent link.");
      } else {
        if (item.parent.id !== prev.id) {
          checks.links = false;
          linkReasons.push(`The parent id "${item.parent.id}" does not match "${prev.id}".`);
        }
        if (String(item.parent.hash || "").toLowerCase() !== parentHashBefore) {
          checks.links = false;
          linkReasons.push("The parent hash does not match the parent mandate.");
        }
      }
      try {
        const prevFp = await keyFingerprint(prev.principal.key);
        const childFp = await keyFingerprint(item.principal.key);
        if (prevFp !== childFp || prev.principal.label !== item.principal.label) {
          checks.principal = false;
          linkReasons.push("The delegated mandate changes the accountable principal.");
        }
      } catch {
        checks.principal = false;
        linkReasons.push("The principal key could not be read.");
      }
      const label = item.agent?.label || "";
      let agentFp = null;
      if (item.agent?.key) {
        try {
          agentFp = await keyFingerprint(item.agent.key);
        } catch {
          checks.signatures = false;
          linkReasons.push("The delegated agent key could not be read.");
        }
      }
      if ((label && seenLabels.has(label)) || (agentFp && seenAgentKeys.has(agentFp))) {
        checks.agents = false;
        linkReasons.push("An agent appears more than once in the delegation chain.");
      }
      for (const reason of attenuationReasons(prev, item)) {
        checks.attenuation = false;
        linkReasons.push(reason);
      }
      const revokedAncestor = chain.slice(0, i).find((m) => m && revoked.has(m.id));
      if (revokedAncestor) {
        checks.revocations = false;
        linkReasons.push(`The parent mandate ${revokedAncestor.id} was revoked, so ${item?.id || "the child"} is not valid.`);
      }
    } else if (i === 0 && item && item.parent !== undefined) {
      checks.links = false;
      linkReasons.push("The root mandate must not have a parent.");
    }

    if (i === 0 && item?.agent) {
      if (item.agent.label) seenLabels.add(item.agent.label);
      if (item.agent.key) {
        try {
          seenAgentKeys.add(await keyFingerprint(item.agent.key));
        } catch {
          // The structure check already reported the bad agent key.
        }
      }
    } else if (i > 0 && item?.agent) {
      if (item.agent.label) seenLabels.add(item.agent.label);
      if (item.agent.key) {
        try {
          seenAgentKeys.add(await keyFingerprint(item.agent.key));
        } catch {
          // The structure check already reported the bad agent key.
        }
      }
    }

    for (const reason of linkReasons) {
      reasons.push(i === 0 ? reason : `Chain: ${reason}`);
    }
    links.push({
      index: i,
      id: item?.id ?? null,
      hash,
      parentHash: parentHashBefore,
      valid: Boolean(res.valid) && linkReasons.length === 0,
      reasons: linkReasons,
    });
    prev = item;
    prevHash = hash;
  }

  const valid = reasons.length === 0 && Object.values(checks).every(Boolean);
  return {
    valid,
    reasons,
    checks,
    links,
    mandateId: leafResult?.mandateId ?? null,
    mandateHash: leafResult?.mandateHash ?? null,
    issuedAt: leafResult?.issuedAt ?? null,
    expires: leafResult?.expires ?? null,
    principal: leafResult?.principal ?? null,
    agent: leafResult?.agent ?? null,
    scope: leafResult?.scope ?? null,
    anchor: rootResult?.anchor ?? "embedded",
    instructions: leafResult?.instructions ?? null,
    depth: Math.max(0, chain.length - 1),
    root: rootResult
      ? { id: chain[0]?.id ?? null, mandateHash: rootResult.mandateHash, agent: chain[0]?.agent ?? null, principal: rootResult.principal }
      : null,
  };
}

/**
 * Verify a signed revocation list. The signature binds the list to its issuer key.
 * Pass requireFresh to fail closed when the list is expired, not yet valid or absent.
 */
export async function verifyRevocationList(list, options = {}) {
  const reasons = [];
  const checks = { structure: true, signature: false, issuerKey: true, fresh: false };
  if (!isPlainObject(list)) {
    return { valid: false, fresh: false, reasons: ["The revocation list is not an object."], checks: { structure: false }, revokedIds: [] };
  }
  if (list.type !== TYPE_REVOCATIONS) reasons.push("This is not a Mandate revocation list.");
  if (list.version !== VERSION) reasons.push("Unsupported revocation list version.");
  if (!isPlainObject(list.issuer)) reasons.push("The revocation list has no issuer.");
  else {
    if (typeof list.issuer.label !== "string" || !list.issuer.label.trim()) reasons.push("The issuer has no label.");
    const key = list.issuer.key;
    if (!isPlainObject(key) || key.kty !== "EC" || key.crv !== "P-256" || !key.x || !key.y) reasons.push("The issuer key is not a P-256 public key.");
  }
  if (Number.isNaN(Date.parse(list.issuedAt))) reasons.push("The revocation list issuedAt is missing or not a date.");
  if (Number.isNaN(Date.parse(list.expiresAt))) reasons.push("The revocation list expiresAt is missing or not a date.");
  if (!Array.isArray(list.entries)) reasons.push("The revocation list needs entries.");
  if (typeof list.signature !== "string" || !list.signature) reasons.push("The revocation list has no signature.");
  const ids = new Set();
  if (Array.isArray(list.entries)) {
    for (const [i, entry] of list.entries.entries()) {
      if (!isPlainObject(entry) || typeof entry.id !== "string" || !entry.id.trim()) {
        reasons.push(`Revocation entry ${i + 1} has no mandate id.`);
        continue;
      }
      if (Number.isNaN(Date.parse(entry.revokedAt))) reasons.push(`Revocation entry ${i + 1} has no valid revokedAt date.`);
      if (entry.reason !== undefined && typeof entry.reason !== "string") reasons.push(`Revocation entry ${i + 1} has a non-string reason.`);
      if (ids.has(entry.id)) reasons.push(`Revocation entry ${i + 1} repeats mandate id ${entry.id}.`);
      ids.add(entry.id);
    }
  }
  if (reasons.length) {
    checks.structure = false;
    return { valid: false, fresh: false, reasons, checks, revokedIds: [...ids] };
  }
  const { signature, ...unsigned } = list;
  checks.signature = await verifyObject(unsigned, signature, list.issuer.key);
  if (!checks.signature) reasons.push("The revocation list signature does not match its text.");
  const issuerFingerprint = await keyFingerprint(list.issuer.key);
  if (list.issuer.keyFingerprint && String(list.issuer.keyFingerprint).toLowerCase() !== issuerFingerprint) {
    checks.issuerKey = false;
    reasons.push("The revocation list issuer key fingerprint does not match its key.");
  }
  if (options.expectedIssuerFingerprint) {
    checks.issuerKey = issuerFingerprint === String(options.expectedIssuerFingerprint).toLowerCase();
    if (!checks.issuerKey) reasons.push("The revocation list issuer does not match the pinned issuer key.");
  }
  const now = options.now instanceof Date ? options.now : new Date(options.now || Date.now());
  const age = now.getTime() - Date.parse(list.issuedAt);
  checks.fresh = now >= new Date(list.issuedAt) && now <= new Date(list.expiresAt);
  if (options.maxAgeMs !== undefined && age > Number(options.maxAgeMs)) checks.fresh = false;
  if (options.requireFresh && !checks.fresh) {
    reasons.push("The revocation list is expired, not yet valid or stale.");
  }
  const valid = reasons.length === 0;
  return {
    valid,
    fresh: checks.fresh,
    reasons,
    checks,
    revokedIds: [...ids],
    issuerFingerprint,
    issuedAt: list.issuedAt,
    expiresAt: list.expiresAt,
    hash: await sha256Hex(canonical(list)),
  };
}

/** Sign a revocation list with its issuer key. Entries carry id, revokedAt and optional reason. */
export async function issueRevocationList(fields, issuerPrivateJwk) {
  const issuerKey = fields.issuerKey;
  const fingerprint = await keyFingerprint(issuerKey);
  const unsigned = {
    type: TYPE_REVOCATIONS,
    version: VERSION,
    issuer: { label: fields.issuerLabel, key: issuerKey, keyFingerprint: fingerprint },
    issuedAt: fields.issuedAt,
    expiresAt: fields.expiresAt,
    entries: (fields.entries || []).map((entry) => ({
      id: entry.id,
      revokedAt: entry.revokedAt,
      ...(entry.reason !== undefined ? { reason: entry.reason } : {}),
    })),
  };
  const signature = await signObject(unsigned, issuerPrivateJwk);
  return { ...unsigned, signature };
}

/** Normalise an action request into the fields a permit binds and its digest. */
export async function normalizeActionRequest(request = {}) {
  const r = isPlainObject(request) ? request : {};
  let argsHash = typeof r.argsHash === "string" ? r.argsHash.toLowerCase() : "";
  if (!argsHash) argsHash = await sha256Hex(canonical(r.args === undefined ? null : r.args));
  const base = {
    action: String(r.action || ""),
    site: String(r.site || ""),
    argsHash,
    nonce: String(r.nonce || ""),
    expiresAt: String(r.expiresAt || ""),
  };
  return { ...base, digest: await sha256Hex(canonical(base)) };
}

/** Sign a permit that binds a countersignature to one exact action request. */
export async function issuePermit(fields, partnerPrivateJwk) {
  const partnerKey = fields.partnerKey;
  const fingerprint = await keyFingerprint(partnerKey);
  const request = await normalizeActionRequest(fields.request || fields);
  const unsigned = {
    type: TYPE_PERMIT,
    version: VERSION,
    mandateId: fields.mandateId,
    mandateHash: fields.mandateHash,
    request,
    issuedAt: fields.issuedAt || fields.at,
    partner: { label: fields.partnerLabel, keyFingerprint: fingerprint },
  };
  const signature = await signObject(unsigned, partnerPrivateJwk);
  return { ...unsigned, signature, partnerKey };
}

/** Verify an action permit, its expiry, its mandate link and optional replay/request checks. */
export async function verifyPermit(permit, options = {}) {
  const reasons = [];
  const checks = { structure: true, signature: false, partnerKey: true, notExpired: false, requestMatches: true, mandate: true, notReplayed: true };
  if (!isPlainObject(permit)) return { valid: false, reasons: ["The permit is not an object."], checks: { structure: false } };
  if (permit.type !== TYPE_PERMIT) reasons.push("This is not a Mandate action permit.");
  if (permit.version !== VERSION) reasons.push("Unsupported permit version.");
  if (typeof permit.mandateId !== "string" || !permit.mandateId) reasons.push("The permit has no mandate id.");
  if (!/^[0-9a-f]{64}$/i.test(String(permit.mandateHash || ""))) reasons.push("The permit has no SHA-256 mandate hash.");
  if (Number.isNaN(Date.parse(permit.issuedAt))) reasons.push("The permit issuedAt is missing or not a date.");
  if (typeof permit.signature !== "string" || !permit.signature) reasons.push("The permit has no signature.");
  if (!isPlainObject(permit.partnerKey)) reasons.push("The permit has no partner key.");
  const req = permit.request;
  if (!isPlainObject(req)) reasons.push("The permit has no request.");
  else {
    if (typeof req.action !== "string" || !req.action.trim()) reasons.push("The permit request has no action.");
    if (!isHttpUrl(req.site)) reasons.push("The permit request site is not an http(s) URL.");
    if (!/^[0-9a-f]{64}$/i.test(String(req.argsHash || ""))) reasons.push("The permit request has no SHA-256 arguments hash.");
    if (typeof req.nonce !== "string" || !req.nonce.trim()) reasons.push("The permit request has no nonce.");
    if (Number.isNaN(Date.parse(req.expiresAt))) reasons.push("The permit request expiresAt is missing or not a date.");
    if (!/^[0-9a-f]{64}$/i.test(String(req.digest || ""))) reasons.push("The permit request has no digest.");
    else {
      const { digest, ...base } = req;
      const actualDigest = await sha256Hex(canonical(base));
      if (actualDigest !== String(digest).toLowerCase()) reasons.push("The permit request digest does not match the request.");
    }
  }
  if (reasons.length) {
    checks.structure = false;
    return { valid: false, reasons, checks };
  }
  const { signature, partnerKey, ...unsigned } = permit;
  const partnerFingerprint = await keyFingerprint(partnerKey);
  if (permit.partner?.keyFingerprint && permit.partner.keyFingerprint !== partnerFingerprint) {
    checks.partnerKey = false;
    reasons.push("The partner key fingerprint does not match the permit key.");
  }
  if (options.expectedPartnerFingerprint) {
    checks.partnerKey = partnerFingerprint === String(options.expectedPartnerFingerprint).toLowerCase();
    if (!checks.partnerKey) reasons.push("The partner key does not match the pinned permit key.");
  }
  checks.signature = await verifyObject(unsigned, signature, partnerKey);
  if (!checks.signature) reasons.push("The partner signature does not match the permit.");
  const now = options.now instanceof Date ? options.now : new Date(options.now || Date.now());
  checks.notExpired = now <= new Date(permit.request.expiresAt);
  if (!checks.notExpired) reasons.push("The action permit expired.");
  if (options.request !== undefined) {
    const expected = await normalizeActionRequest(options.request);
    checks.requestMatches = expected.digest === permit.request.digest;
    if (!checks.requestMatches) reasons.push("The permit is for a different action request.");
  }
  if (options.mandateHash && String(options.mandateHash).toLowerCase() !== String(permit.mandateHash).toLowerCase()) {
    checks.mandate = false;
    reasons.push("The permit is for a different mandate.");
  }
  if (options.mandateId && options.mandateId !== permit.mandateId) {
    checks.mandate = false;
    reasons.push("The permit is for a different mandate id.");
  }
  if (Array.isArray(options.seenNonces) && options.seenNonces.includes(permit.request.nonce)) {
    checks.notReplayed = false;
    reasons.push("The permit nonce has already been used.");
  }
  const valid = reasons.length === 0 && Object.values(checks).every(Boolean);
  return {
    valid,
    reasons,
    checks,
    mandateId: permit.mandateId,
    mandateHash: permit.mandateHash,
    request: permit.request,
    permitDigest: permit.request.digest,
    partnerFingerprint,
    issuedAt: permit.issuedAt,
    expiresAt: permit.request.expiresAt,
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
