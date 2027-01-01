// Manual page for the Koodanga Counterparty Desk. It uses the same CounterpartyDesk
// class and key storage as the bridge shared read, so a countersign made by hand and one
// made for a calling assistant verify the same way.

import { CounterpartyDesk } from "./partner.js";

const desk = new CounterpartyDesk();
const byId = (id) => document.getElementById(id);

function showResult(result) {
  const status = byId("desk-result");
  const ackBox = byId("desk-ack");
  if (!result.ok) {
    status.textContent = `Could not check: ${(result.reasons || []).join(" ")}`;
    status.className = "status bad";
    ackBox.value = "";
    return;
  }
  if (result.verdict === "valid") {
    const trust = result.checks?.expectedPrincipal
      ? " The case file matches the pinned case key and mandate hash."
      : " The key is embedded in the mandate (self-issued).";
    status.textContent = `Signature valid. ${result.principal?.label ?? "The principal"} authorised ${result.agent?.label ?? "the agent"}. The desk countersigned mandate ${result.mandateId}.${trust}`;
    status.className = "status ok";
    ackBox.value = JSON.stringify(result.ack, null, 2);
  } else {
    status.textContent = `Not valid. No countersign was made. ${(result.reasons || []).join(" ")}`;
    status.className = "status bad";
    ackBox.value = "";
  }
}

async function refreshKey() {
  const state = await desk.getState();
  byId("desk-key").textContent = state.keyFingerprint;
}

byId("case-check-button").addEventListener("click", async () => {
  const status = byId("desk-result");
  status.textContent = "Fetching the case file and checking…";
  status.className = "status";
  try {
    showResult(await desk.check({ case: true }));
  } catch (error) {
    status.textContent = `Could not check: ${error?.message || error}`;
    status.className = "status bad";
  }
});

byId("mandate-check-button").addEventListener("click", async () => {
  const text = byId("mandate-text").value.trim();
  if (!text) {
    byId("desk-result").textContent = "Paste a mandate first.";
    byId("desk-result").className = "status bad";
    return;
  }
  try {
    showResult(await desk.check({ mandate: text }));
  } catch (error) {
    byId("desk-result").textContent = `Could not check: ${error?.message || error}`;
    byId("desk-result").className = "status bad";
  }
});

refreshKey();
