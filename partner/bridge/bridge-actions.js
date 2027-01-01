// The reads this desk shares with the sites that call its network.
// bridge/agent-manifest.json loads this module in the bridge frame on the desk's origin.
// The frame has no page. The desk checks a mandate with its own key and returns the
// countersign. It holds nothing from the main site except what the case file shows.

import { CounterpartyDesk } from "../js/partner.js";

class BridgeActions {
  /** Every site may ask: the desk returns only a public verdict and a countersign. */
  static EVERY_SITE = ["*"];

  /** The desk object. Its key lives in this origin's localStorage. */
  static desk = new CounterpartyDesk();

  /**
   * Register the shared read with the bridge's registry.
   *
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register(BridgeActions.checkAction());
  }

  /**
   * Describe the shared read: check a mandate and countersign it when it is valid.
   *
   * :return: The action definition.
   */
  static checkAction() {
    return {
      name: "counterparty_check",
      description:
        "Ask the Koodanga Counterparty Desk to check a mandate and countersign it when it is valid. Changes nothing on the desk. Use case true for the real case mandate published by Mandate (checked against the pinned case key and mandate hash), or pass mandate JSON text for one the visitor brought. Returns verdict (valid or not_valid), plain reasons, checks, the mandate id, the desk label and key fingerprint, and ack: the signed acknowledgement, or null when the mandate is not valid. Call it when the visitor asks for a second-origin countersign.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          case: {
            type: "boolean",
            description: "True to check the real Koodanga Research case mandate from the published case file.",
          },
          mandate: {
            type: "string",
            maxLength: 20000,
            description: "Optional mandate JSON text to check instead of the case.",
          },
        },
      },
      execute: BridgeActions.check,
    };
  }

  /**
   * Check the mandate with the desk and sign an acknowledgement when it is valid.
   *
   * :param args: {case?: boolean, mandate?: string}.
   * :return: The desk's verdict, reasons and acknowledgement.
   */
  static check(args = {}) {
    return BridgeActions.desk.check(
      {
        case: args.case === true,
        mandate: args.mandate,
      },
      {},
    );
  }
}

export const registerActions = BridgeActions.registerActions;
