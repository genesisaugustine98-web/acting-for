// Koodanga Counterparty Desk — the second origin of Acting For.
//
// The desk checks a mandate that another site's visitor brought, then signs an
// acknowledgement (a countersign) with its own key if the mandate is valid. The key is
// kept in this origin's localStorage, so the same desk keeps the same key between visits.
// Nothing here reads the main site's page or data: the case file is fetched as public
// JSON over CORS, and the mandate text is treated as data only.

import {
  generateKeyPair,
  issueAck,
  keyFingerprint,
  shortFingerprint,
  verifyMandate,
} from "./mandate.js";

export const PARTNER_LABEL = "Koodanga Counterparty Desk";
export const DEFAULT_CASE_URL = "https://genesisaugustine98-web.github.io/acting-for/data/case.json";
export const KEY_STORE = "acting-for-partner:key-v1";

export class CounterpartyDesk {
  /**
   * @param {{label?: string, caseUrl?: string, storageKey?: string, keyPair?: object, clock?: string|Date|null}} options
   */
  constructor(options = {}) {
    this.label = options.label || PARTNER_LABEL;
    this.caseUrl = options.caseUrl || DEFAULT_CASE_URL;
    this.storageKey = options.storageKey || KEY_STORE;
    this.keyPair = options.keyPair || null;
    this.clock = options.clock || null;
    this.lastAck = null;
  }

  /** The desk's time. Tests can pin it. */
  now() {
    return this.clock ? new Date(this.clock) : new Date();
  }

  /** Load the desk's key from this origin, or make one and keep it. */
  async loadOrCreateKey() {
    if (this.keyPair) return this.keyPair;
    try {
      if (typeof localStorage !== "undefined") {
        const raw = localStorage.getItem(this.storageKey);
        const parsed = raw ? JSON.parse(raw) : null;
        if (parsed && parsed.privateJwk && parsed.publicJwk) {
          this.keyPair = parsed;
          return parsed;
        }
      }
    } catch {
      // A broken store falls through to a fresh key for this page load.
    }
    const pair = await generateKeyPair();
    this.keyPair = { privateJwk: pair.privateJwk, publicJwk: pair.publicJwk };
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(this.storageKey, JSON.stringify(this.keyPair));
      }
    } catch {
      // The key still works for this page load.
    }
    return this.keyPair;
  }

  /** Read the desk's state for the page. */
  async getState() {
    const pair = await this.loadOrCreateKey();
    const fingerprint = shortFingerprint(await keyFingerprint(pair.publicJwk));
    return {
      partner: this.label,
      keyFingerprint: fingerprint,
      caseUrl: this.caseUrl,
      now: this.now().toISOString(),
      lastAck: this.lastAck,
      limits: {
        note: "The desk checks the signature, the dates and the scope at the time shown. It does not prove who holds the principal's key in the real world.",
      },
    };
  }

  /** Fetch the real case file from the main site, as public JSON. */
  async loadCaseMandate(options = {}) {
    const url = options.caseUrl || this.caseUrl;
    const response = await fetch(url, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`Could not read the case file (HTTP ${response.status}).`);
    }
    const data = await response.json();
    if (!data || !data.mandate || typeof data.mandate !== "object") {
      throw new Error("The case file has no mandate.");
    }
    return data.mandate;
  }

  /**
   * Check a mandate and countersign it when it is valid.
   *
   * :param input: {case: true} to check the real case file, or {mandate: object|string}.
   * :param options: {revoked: [ids], caseUrl: string}.
   * :return: ok true with verdict and ack (ack null when not valid), or ok false with a reason.
   */
  async check(input, options = {}) {
    let mandate = input?.mandate;
    if (input?.case) {
      try {
        mandate = await this.loadCaseMandate(options);
      } catch (error) {
        return {
          ok: false,
          field: "case",
          verdict: "error",
          reasons: [String(error?.message || error)],
        };
      }
    }
    if (mandate === undefined || mandate === null || mandate === "") {
      return { ok: false, field: "mandate", verdict: "error", reasons: ["Give case: true or a mandate to check."] };
    }
    let result;
    try {
      result = await verifyMandate(mandate, { now: this.now(), revoked: options.revoked || [] });
    } catch (error) {
      return { ok: true, verdict: "not_valid", reasons: [String(error?.message || error)], ack: null };
    }
    const pair = await this.loadOrCreateKey();
    const partnerFingerprint = await keyFingerprint(pair.publicJwk);
    let ack = null;
    if (result.valid) {
      ack = await issueAck(
        {
          mandateId: result.mandateId,
          mandateHash: result.mandateHash,
          verdict: "valid",
          checks: result.checks,
          partnerLabel: this.label,
          at: this.now().toISOString(),
          partnerKey: pair.publicJwk,
        },
        pair.privateJwk,
      );
      this.lastAck = ack;
    }
    return {
      ok: true,
      verdict: result.valid ? "valid" : "not_valid",
      reasons: result.reasons,
      checks: result.checks,
      mandateId: result.mandateId || null,
      principal: result.principal || null,
      agent: result.agent || null,
      scope: result.scope || null,
      expires: result.expires || null,
      partner: {
        label: this.label,
        key: pair.publicJwk,
        keyFingerprint: partnerFingerprint,
        keyFingerprintShort: shortFingerprint(partnerFingerprint),
      },
      ack,
      note: result.valid
        ? "The desk countersigned the mandate. It checked the signature, dates and scope at the time in the acknowledgement."
        : "No countersign: the mandate failed a check.",
    };
  }
}
