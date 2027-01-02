// Mandate — page logic.
//
// One page object owns all state. The page's buttons call its methods, and so do the
// assistant's website actions (site-actions.js). Rules live here, not in the action
// wrappers and not in the model's instructions.

import { CASE } from "./case-data.js";
import { EXTRA_SAMPLES } from "./extra-samples.js";
import { SAMPLES } from "./samples.js";
import {
  generateKeyPair,
  issueMandate,
  keyFingerprint,
  mandateHash,
  shortFingerprint,
  signObject,
  splitList,
  verifyMandate,
  verifyMandateChain,
  verifyReceiptChain,
} from "./mandate.js";

const STORAGE_KEY = "acting-for:v1";
const DAY_MS = 24 * 60 * 60 * 1000;

/** Pinned identity of the real case: a tampered case file with a swapped key fails. */
export const CASE_PINS = {
  principalFingerprint: "31f73f4667677a979196a62c10cd19f806404436a27994768f71ef4b8c5392a0",
  mandateHash: "533e87de1afdeea147eb8ee6c000f1621d0775015c6c6877a624e6ad703b0e1a",
};

function isHttpUrl(text) {
  try {
    const url = new URL(text);
    return url.protocol === "https:" || url.protocol === "http:";
  } catch {
    return false;
  }
}

function formatNumber(n) {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

export class ActingForPage {
  /** The one page object. Set below when a document exists. */
  static page = null;

  /** Tests may pin the clock here with an ISO date. Null means the real time. */
  static clock = null;

  /** The current time as a Date. */
  static currentTime() {
    return ActingForPage.clock ? new Date(ActingForPage.clock) : new Date();
  }

  constructor() {
    this.case = CASE;
    this.samples = SAMPLES;
    this.extraSamples = EXTRA_SAMPLES;
    this.checkResult = null;
    this.lastCheck = null;
    this.lastIssued = null;
    this.lastChain = null;
    /** @type {{id: string, mandate: object, revoked: boolean}[]} */
    this.myMandates = [];
    this.load();
  }

  /** Read the visitor's own mandates from this browser. Never fails the page. */
  load() {
    try {
      if (typeof localStorage === "undefined") return;
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return;
      const data = JSON.parse(raw);
      if (Array.isArray(data.mandates)) {
        this.myMandates = data.mandates
          .filter((m) => m && typeof m.id === "string" && m.mandate && typeof m.mandate === "object")
          .map((m) => ({ id: m.id, mandate: m.mandate, revoked: Boolean(m.revoked) }));
      }
    } catch {
      // A broken or blocked store never stops the page.
    }
  }

  /** Save the visitor's own mandates in this browser. Private keys are never saved. */
  save() {
    try {
      if (typeof localStorage === "undefined") return;
      localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          version: 1,
          mandates: this.myMandates.map((m) => ({ id: m.id, mandate: m.mandate, revoked: m.revoked })),
        }),
      );
    } catch {
      // The page still works; the list just will not survive a reload.
    }
  }

  /** Ids the visitor revoked on this page. Passed to every check. */
  revokedIds() {
    return this.myMandates.filter((m) => m.revoked).map((m) => m.id);
  }

  /** Return plain JSON state for the page and the assistant. */
  getState() {
    const c = this.case;
    const now = ActingForPage.currentTime();
    return {
      today: now.toISOString().slice(0, 10),
      now: now.toISOString(),
      case: {
        mandateId: c.mandate.id,
        principal: c.principal.label,
        agent: c.mandate.agent,
        actions: c.mandate.scope.actions,
        sites: c.mandate.scope.sites,
        issuedAt: c.mandate.issuedAt,
        expires: c.mandate.expires,
        totals: c.operation.totals,
        chainCount: c.receipts.count,
        chainRoot: c.receipts.root,
        evidenceUrl: c.operation.evidenceUrl,
        note: c.operation.note,
      },
      check: this.checkResult,
      chain: this.lastChain,
      myMandates: this.myMandates.map((m) => ({
        id: m.id,
        principal: m.mandate.principal?.label,
        agent: m.mandate.agent?.label,
        agentOrigin: m.mandate.agent?.origin,
        actions: m.mandate.scope?.actions,
        sites: m.mandate.scope?.sites,
        expires: m.mandate.expires,
        revoked: m.revoked,
      })),
      lastIssued: this.lastIssued
        ? { id: this.lastIssued.id, hash: this.lastIssued.hash, expires: this.lastIssued.expires }
        : null,
      limits: {
        note: "This page checks signatures, scope, dates and local revocations. It does not prove who holds the key in the real world, and it does not contact any server.",
      },
    };
  }

  /** Check one mandate given as an object or JSON text. Never throws on bad input. */
  async checkText(input, label = "", pins = {}) {
    const result = await verifyMandate(input, {
      now: ActingForPage.currentTime(),
      revoked: this.revokedIds(),
      ...pins,
    });
    this.checkResult = {
      label,
      verdict: result.valid ? "valid" : "not_valid",
      reasons: result.reasons,
      checks: result.checks || null,
      anchor: result.anchor || "embedded",
      instructions: result.instructions || null,
      mandateId: result.mandateId || null,
      principal: result.principal || null,
      agent: result.agent || null,
      scope: result.scope || null,
      expires: result.expires || null,
    };
    this.lastCheck = { ...this.checkResult, mandate: result.valid ? input : undefined };
    this.render();
    return {
      ok: true,
      verdict: this.checkResult.verdict,
      reasons: this.checkResult.reasons,
      checks: this.checkResult.checks,
      mandateId: this.checkResult.mandateId,
      principal: this.checkResult.principal,
      agent: this.checkResult.agent,
      scope: this.checkResult.scope,
      expires: this.checkResult.expires,
      anchor: this.checkResult.anchor,
      instructions: this.checkResult.instructions,
    };
  }

  /** Check one of the newer demo samples: a delegation chain or an instruction-bound mandate. */
  async checkExtraSample(sample) {
    const options = { now: ActingForPage.currentTime(), revoked: this.revokedIds() };
    let result;
    if (sample.kind === "chain") {
      result = await verifyMandateChain(sample.chain, options);
    } else {
      result = await verifyMandate(sample.mandate, {
        ...options,
        instructions: sample.verifyInstructions !== undefined ? sample.verifyInstructions : sample.instructions,
        requireInstructions: true,
      });
    }
    this.checkResult = {
      label: sample.title,
      verdict: result.valid ? "valid" : "not_valid",
      reasons: result.reasons,
      checks: result.checks || null,
      anchor: result.anchor || "embedded",
      instructions: result.instructions || null,
      mandateId: result.mandateId || null,
      principal: result.principal || null,
      agent: result.agent || null,
      scope: result.scope || null,
      expires: result.expires || null,
      depth: result.depth,
    };
    this.lastCheck = { ...this.checkResult, mandate: sample.mandate };
    this.render();
    return {
      ok: true,
      verdict: this.checkResult.verdict,
      reasons: this.checkResult.reasons,
      checks: this.checkResult.checks,
      mandateId: this.checkResult.mandateId,
      principal: this.checkResult.principal,
      agent: this.checkResult.agent,
      scope: this.checkResult.scope,
      expires: this.checkResult.expires,
      anchor: this.checkResult.anchor,
      instructions: this.checkResult.instructions,
    };
  }

  /** Check one of the named mandates: the real case, or a sample. */
  async checkNamed(which) {
    if (which === "case") {
      return this.checkText(this.case.mandate, "Real case mandate", {
        expectedPrincipalFingerprint: CASE_PINS.principalFingerprint,
        expectedMandateHash: CASE_PINS.mandateHash,
      });
    }
    const sample = this.samples.find((s) => s.id === which);
    if (sample) return this.checkText(sample.mandate, sample.title);
    const extra = this.extraSamples.find((s) => s.id === which);
    if (extra) return this.checkExtraSample(extra);
    return {
      ok: false,
      reason: `No mandate is named "${which}". Use case, valid, expired, tampered, delegated, delegated-widened, instructions or instructions-drift.`,
      field: "which",
    };
  }

  /**
   * Demonstrate two forgeries against the real case: a self-consistent mandate
   * signed with a fresh key, and an edited scope with the original signature.
   * Both look plausible; the pins and signature check reject them.
   */
  async forgeCase(method = "swapped-key") {
    const { signature, ...unsigned } = JSON.parse(JSON.stringify(this.case.mandate));
    let forged;
    let label;
    if (method === "tampered-scope") {
      forged = { ...unsigned, signature };
      forged.scope.actions = [...forged.scope.actions, "send_money"];
      label = "Forged: scope edited after signing";
    } else {
      const pair = await generateKeyPair();
      forged = {
        ...unsigned,
        principal: { label: "Forged principal", key: pair.publicJwk },
      };
      forged.signature = await signObject(forged, pair.privateJwk);
      label = "Forged: fresh key re-signs the whole case";
    }
    return this.checkText(forged, label, {
      expectedPrincipalFingerprint: CASE_PINS.principalFingerprint,
      expectedMandateHash: CASE_PINS.mandateHash,
    });
  }

  /** Verify the real case's receipt chain in this browser. */
  async verifyCaseChain() {
    const result = await verifyReceiptChain(this.case.receipts.items);
    const matchesPublished = result.ok && result.root === this.case.receipts.root;
    this.lastChain = {
      valid: result.ok,
      count: result.count,
      root: result.root,
      matchesPublished,
      reasons: result.reasons,
    };
    this.render();
    return {
      ok: true,
      chainValid: result.ok,
      matchesPublishedRoot: matchesPublished,
      count: result.count,
      root: result.root,
      reasons: result.reasons,
    };
  }

  /** Validate the fields for a new mandate. Returns the cleaned fields or a refusal. */
  validateIssue(args) {
    const principalLabel = String(args?.label ?? "").trim();
    const agentLabel = String(args?.agentLabel ?? "").trim();
    const agentOrigin = String(args?.agentOrigin ?? "").trim();
    const actions = splitList(args?.actions);
    const sites = splitList(args?.sites);
    const days = Number(args?.days);
    if (principalLabel.length < 1 || principalLabel.length > 80) {
      return { ok: false, field: "label", reason: "Who the agent works for must be 1 to 80 characters." };
    }
    if (agentLabel.length < 1 || agentLabel.length > 80) {
      return { ok: false, field: "agentLabel", reason: "The agent name must be 1 to 80 characters." };
    }
    if (!isHttpUrl(agentOrigin)) {
      return { ok: false, field: "agentOrigin", reason: "The agent origin must be an http(s) URL." };
    }
    if (!actions.length || actions.length > 12) {
      return { ok: false, field: "actions", reason: "List 1 to 12 actions, separated by commas." };
    }
    for (const a of actions) {
      if (a.length > 60) return { ok: false, field: "actions", reason: `The action "${a.slice(0, 20)}..." is too long. Keep each action under 60 characters.` };
    }
    if (!sites.length || sites.length > 5) {
      return { ok: false, field: "sites", reason: "List 1 to 5 sites, separated by commas." };
    }
    for (const s of sites) {
      if (!isHttpUrl(s)) return { ok: false, field: "sites", reason: `"${s}" is not an http(s) URL.` };
    }
    if (!Number.isInteger(days) || days < 1 || days > 30) {
      return { ok: false, field: "days", reason: "Choose 1 to 30 days." };
    }
    return { ok: true, principalLabel, agentLabel, agentOrigin, actions, sites, days };
  }

  /** Issue a mandate signed in this browser. The private key stays in this page's memory. */
  async issueMandate(args) {
    const clean = this.validateIssue(args);
    if (!clean.ok) return clean;
    const now = ActingForPage.currentTime();
    const { publicJwk, privateJwk } = await generateKeyPair();
    const bytes = new Uint8Array(3);
    crypto.getRandomValues(bytes);
    const suffix = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    const id = `AF-${now.toISOString().slice(0, 10)}-${suffix}`;
    const expires = new Date(now.getTime() + clean.days * DAY_MS).toISOString();
    const mandate = await issueMandate(
      {
        id,
        issuedAt: now.toISOString(),
        notBefore: now.toISOString(),
        expires,
        principalLabel: clean.principalLabel,
        principalKey: publicJwk,
        agentLabel: clean.agentLabel,
        agentOrigin: clean.agentOrigin,
        agentNetwork: "",
        actions: clean.actions,
        sites: clean.sites,
        limits: { maxPayments: 0 },
        nonce: id,
      },
      privateJwk,
    );
    const hash = await mandateHash(mandate);
    const fingerprint = await keyFingerprint(publicJwk);
    // Sign with the one-time key, then let it fall out of scope: it is never stored or reused.
    this.myMandates.push({ id, mandate, revoked: false });
    this.lastIssued = {
      id,
      hash,
      expires,
      mandate,
      principalFingerprint: shortFingerprint(fingerprint),
    };
    this.save();
    this.render();
    return {
      ok: true,
      id,
      mandateHash: hash,
      expires,
      principalFingerprint: shortFingerprint(fingerprint),
      mandate,
    };
  }

  /** Revoke one of this visitor's mandates on this page. */
  revokeMandate(args) {
    const id = String(args?.id ?? "").trim();
    if (!id) return { ok: false, field: "id", reason: "Say which mandate to revoke. Use the id from website_get_acting_for_state." };
    const found = this.myMandates.find((m) => m.id === id);
    if (!found) {
      return { ok: false, field: "id", reason: `No mandate with id ${id} was issued on this page.` };
    }
    if (found.revoked) {
      return { ok: false, field: "id", reason: `Mandate ${id} is already revoked.` };
    }
    found.revoked = true;
    this.save();
    this.render();
    return { ok: true, id, revoked: true, note: "The revocation is kept in this browser. On another page, this mandate still verifies until that page checks this revocation list." };
  }

  /** Write the current state into the page's elements as plain text. */
  render() {
    if (typeof document === "undefined") return;
    const set = (id, text) => {
      const el = document.querySelector(`#${id}`);
      if (el) el.textContent = text;
    };
    const show = (id, visible) => {
      const el = document.querySelector(`#${id}`);
      if (el) el.hidden = !visible;
    };
    const setClass = (id, cls) => {
      const el = document.querySelector(`#${id}`);
      if (el) el.setAttribute("class", cls);
    };
    const c = this.case;
    const t = c.operation.totals;
    set(
      "case-numbers",
      `${formatNumber(t.storedRows)} stored rows · ${formatNumber(t.accepted)} accepted · ${t.batches} batch receipts`,
    );
    set(
      "case-mandate-line",
      `Mandate ${c.mandate.id} · ${c.principal.label} → ${c.mandate.agent.label} · ${c.mandate.scope.actions.join(", ")} · valid until ${c.mandate.expires}`,
    );
    set("case-chain", `${c.receipts.count} receipts · root ${c.receipts.root.slice(0, 16)}…`);
    if (this.lastChain) {
      const v = this.lastChain;
      set(
        "case-verify",
        v.valid && v.matchesPublished
          ? `Verified in this browser: ${v.count} receipts, every hash matches, root equals the published root.`
          : `Chain check failed: ${v.reasons.join(" ") || "root mismatch"}`,
      );
      setClass("case-verify", v.valid && v.matchesPublished ? "status ok" : "status bad");
    } else {
      set("case-verify", "");
      setClass("case-verify", "status");
    }

    if (this.checkResult) {
      const r = this.checkResult;
      if (r.verdict === "valid") {
        const trust = r.anchor === "pinned"
          ? " Trust anchor: pinned to an expected key or hash."
          : " Trust anchor: embedded in the mandate (self-issued; no external key was pinned).";
        const instructions = r.instructions
          ? r.instructions.status === "match"
            ? " Instructions: match the bound hash."
            : " Instructions: not supplied, so the drift check was skipped."
          : "";
        const chain = r.depth !== undefined ? ` Delegation: ${r.depth} hop(s), attenuation checked.` : "";
        set(
          "check-result",
          `Signature valid. ${r.principal?.label ?? "Principal"} (key ${r.principal?.fingerprintShort ?? ""}) authorised ${r.agent?.label ?? "the agent"}. Actions: ${r.scope?.actions?.join(", ")}. Sites: ${r.scope?.sites?.join(", ")}. Valid until ${r.expires}.${trust}${instructions}${chain}`,
        );
      } else {
        const anchor = r.anchor === "mismatch" ? " Trust anchor: mismatch with the pinned key or hash." : "";
        set("check-result", `Not valid. ${r.reasons.join(" ") || "A check failed."}${anchor}`);
      }
      setClass("check-result", r.verdict === "valid" ? "status ok" : "status bad");
    } else {
      set("check-result", "");
      setClass("check-result", "status");
    }

    if (this.lastIssued) {
      set("issued-json", JSON.stringify(this.lastIssued.mandate, null, 2));
      set(
        "issue-result",
        `Signed in this browser: ${this.lastIssued.id}. Key ${this.lastIssued.principalFingerprint}. Valid until ${this.lastIssued.expires}.`,
      );
      setClass("issue-result", "status ok");
    } else {
      set("issued-json", "");
      set("issue-result", "");
      setClass("issue-result", "status");
    }
    show("issued-wrap", Boolean(this.lastIssued));
    show("revoke-button", this.myMandates.length > 0);

    if (this.myMandates.length) {
      set(
        "issued-list",
        this.myMandates
          .map((m) => `${m.id} · ${m.mandate.agent?.label ?? "agent"} · ${m.revoked ? "REVOKED" : "active"} · until ${m.mandate.expires}`)
          .join("\n"),
      );
    } else {
      set("issued-list", "No mandates issued in this browser yet.");
    }
  }

  /** Connect the page's buttons and forms to this object. */
  bind() {
    if (typeof document === "undefined") return;
    const on = (id, event, handler) => {
      const el = document.querySelector(`#${id}`);
      if (el) el.addEventListener(event, handler);
    };
    on("check-button", "click", () => {
      const text = document.querySelector("#check-text")?.value?.trim() || "";
      const sample = document.querySelector("#check-sample")?.value || "";
      if (text) return this.checkText(text);
      if (sample) return this.checkNamed(sample);
      return this.checkNamed("valid");
    });
    on("case-verify-button", "click", () => this.verifyCaseChain());
    on("forge-swapped-button", "click", () => this.forgeCase("swapped-key"));
    on("forge-tampered-button", "click", () => this.forgeCase("tampered-scope"));
    const form = document.querySelector("#issue-form");
    if (form) {
      form.addEventListener("submit", (event) => {
        event?.preventDefault?.();
        return this.issueMandate({
          label: document.querySelector("#issue-label")?.value ?? "",
          agentLabel: document.querySelector("#issue-agent")?.value ?? "",
          agentOrigin: document.querySelector("#issue-origin")?.value ?? "",
          actions: document.querySelector("#issue-actions")?.value ?? "",
          sites: document.querySelector("#issue-sites")?.value ?? "",
          days: document.querySelector("#issue-days")?.value ?? 7,
        });
      });
    }
    on("revoke-button", "click", () => {
      const last = this.myMandates[this.myMandates.length - 1];
      return this.revokeMandate({ id: last ? last.id : "" });
    });
  }
}

if (typeof document !== "undefined") {
  ActingForPage.page = new ActingForPage();
  ActingForPage.page.bind();
  ActingForPage.page.render();
}
