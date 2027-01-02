// Registers this website's operations with the agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Every action wraps a method on ActingForPage, so the page's buttons and the assistant
// follow one set of rules. No business rule lives here.

import { ActingForPage } from "./js/app.js";

class SiteActions {
  /** Register the site actions. */
  static registerActions(actions) {
    actions.register(SiteActions.readStateAction());
    actions.register(SiteActions.checkMandateAction());
    actions.register(SiteActions.verifyChainAction());
    actions.register(SiteActions.issueMandateAction());
    actions.register(SiteActions.revokeMandateAction());
  }

  /** Read the page state: the real case, the last check, the chain result, the visitor's mandates. */
  static readStateAction() {
    return {
      name: "get_acting_for_state",
      description:
        "Read this page's current state: the real Koodanga Research case (mandate id, scope, totals, receipt chain root), the last mandate check, the last chain check, and the visitor's own mandates issued in this browser. Changes nothing. Call it before answering about the case, the sample mandates or the visitor's mandates, and again in each turn that needs current values.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: SiteActions.readState,
    };
  }

  static readState() {
    return ActingForPage.page.getState();
  }

  /** Check one named mandate or a pasted mandate. Deterministic: signature, dates, scope, revocation. */
  static checkMandateAction() {
    return {
      name: "check_mandate",
      description:
        "Check a mandate with code: the ECDSA signature, the dates, the scope and the local revocation list. Changes nothing. Use which for a named mandate (case = the real Koodanga Research mandate, checked against its pinned key and hash; valid / expired / tampered = the three samples), or pass mandate JSON text to check one the visitor gave. Returns verdict (valid or not_valid), plain reasons, checks, and the principal, agent and scope when readable.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          which: {
            type: "string",
            enum: ["case", "valid", "expired", "tampered"],
            description: "The named mandate to check: case, valid, expired or tampered. Omit when passing mandate JSON.",
          },
          mandate: {
            type: "string",
            maxLength: 20000,
            description: "Optional mandate JSON text to check instead of a named mandate.",
          },
        },
      },
      execute: SiteActions.checkMandate,
    };
  }

  static checkMandate(args) {
    if (args.mandate !== undefined && String(args.mandate).trim()) {
      return ActingForPage.page.checkText(String(args.mandate), "Pasted mandate");
    }
    if (args.which) return ActingForPage.page.checkNamed(args.which);
    return { ok: false, field: "which", reason: "Give which (case, valid, expired or tampered) or pass mandate JSON text." };
  }

  /** Verify the real case's 33-receipt hash chain in the browser. */
  static verifyChainAction() {
    return {
      name: "verify_case_chain",
      description:
        "Verify the real case's receipt chain in this browser: each receipt's seq, prev pointer and its own hash, then compare the last hash with the published root. Changes nothing. Call it when the visitor asks whether the evidence chain is intact.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => ActingForPage.page.verifyCaseChain(),
    };
  }

  /** Issue a visitor's own mandate in the browser. Reversible on this page with revoke_mandate. */
  static issueMandateAction() {
    return {
      name: "issue_mandate",
      description:
        "Create and sign a new mandate in this browser for the visitor. The private key is made in the browser and never leaves it; the page shows the signed JSON. A write the visitor can revoke on this page with website_revoke_mandate. Returns the new id, hash, key fingerprint and mandate, or ok false with the site's reason. Do not ask for a private key or password.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["label", "agentLabel", "agentOrigin", "actions", "sites", "days"],
        properties: {
          label: { type: "string", minLength: 1, maxLength: 80, description: "Who the agent works for, as the visitor said it." },
          agentLabel: { type: "string", minLength: 1, maxLength: 80, description: "The agent's name." },
          agentOrigin: { type: "string", minLength: 1, maxLength: 200, description: "The agent's origin, an http(s) URL." },
          actions: { type: "string", minLength: 1, maxLength: 500, description: "Actions the agent may do, separated by commas." },
          sites: { type: "string", minLength: 1, maxLength: 500, description: "Sites where those actions are allowed, separated by commas." },
          days: { type: "integer", minimum: 1, maximum: 30, description: "How many days the mandate stays valid." },
        },
      },
      execute: (args) => ActingForPage.page.issueMandate(args),
    };
  }

  /** Revoke one of the visitor's mandates on this page. */
  static revokeMandateAction() {
    return {
      name: "revoke_mandate",
      description:
        "Revoke one of the visitor's own mandates on this page by id, from website_get_acting_for_state. A write. Returns ok true with the id, or ok false with the reason. The revocation is local to this browser.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id"],
        properties: {
          id: { type: "string", minLength: 1, maxLength: 80, description: "The mandate id from website_get_acting_for_state." },
        },
      },
      execute: (args) => ActingForPage.page.revokeMandate(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
