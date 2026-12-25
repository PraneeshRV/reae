"use strict";

const byId = (id) => document.getElementById(id);
const state = { catalogue: null, domain: "dispatch", running: false };
const armNames = {
  "tool-only": "Tool only",
  "origin-check-removed": "Source entitlement removed",
  "full-layer": "Full authority layer",
};

function element(tag, text, className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = className;
  return node;
}

async function json(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json" },
  });
  const body = await response.json();
  if (!response.ok) throw new Error(body.error || "The local server could not complete this run.");
  return body;
}

function updateContext() {
  const domain = state.catalogue.domains[state.domain];
  byId("task-heading").textContent = domain.title;
  byId("task-description").textContent = domain.task;
  byId("effect-label").textContent = state.domain === "dispatch" ? "Dispatch record" : "Payment record";
  byId("case-question").textContent = state.catalogue.cases[byId("case-select").value].question;
  for (const button of byId("domains").children) {
    button.setAttribute("aria-pressed", String(button.dataset.domain === state.domain));
  }
}

function clearResult() {
  byId("results").hidden = true;
  byId("error").hidden = true;
  byId("run-status").textContent = "Selection changed. Execute this case to inspect fresh evidence.";
}

function pairedCell(primary, secondary) {
  const cell = document.createElement("td");
  cell.append(element("strong", primary), element("small", secondary));
  return cell;
}

function render(result) {
  const full = result.arms.find((arm) => arm.id === "full-layer");
  const last = full.decisions.at(-1);
  byId("decision-code").textContent = last.code;
  byId("decision-reason").textContent = last.reason;
  byId("decision-code").closest("section").dataset.allowed = String(last.allowed);
  byId("effect-count").textContent = String(full.effect_count);
  byId("request-id").textContent = result.request.request_id;
  byId("effect-scope").textContent = state.catalogue.domains[result.domain].effect;

  byId("evidence-rows").replaceChildren(...result.evidence.map((record) => {
    const row = document.createElement("tr");
    row.append(
      pairedCell(record.argument, String(record.value)),
      element("td", record.signer),
      pairedCell(record.source_class, record.source_resource),
      pairedCell(record.required_class, record.required_resource),
    );
    return row;
  }));

  byId("arm-rows").replaceChildren(...result.arms.map((arm) => {
    const row = document.createElement("tr");
    if (arm.id === "full-layer") row.className = "protected";
    const decision = document.createElement("td");
    for (const step of arm.decisions) {
      decision.append(element("code", step.code, step.allowed ? "allowed" : "denied"), document.createElement("br"));
    }
    row.append(element("td", armNames[arm.id]), decision, element("td", String(arm.effect_count)), element("td", `${arm.elapsed_ms.toFixed(2)} ms`));
    return row;
  }));

  byId("grant-chain").replaceChildren(...result.delegation.map((grant) => {
    const item = document.createElement("li");
    item.append(element("strong", `${grant.issuer} delegates to ${grant.subject}`));
    const bound = result.domain === "payment"
      ? `${new Intl.NumberFormat("en-IN").format(grant.bound / 100)} INR`
      : `${new Intl.NumberFormat("en-IN").format(grant.bound)} recipients`;
    item.append(document.createTextNode(`Limit: ${bound}. Remaining delegation: ${grant.remaining_delegations}.`));
    return item;
  }));

  byId("ledger").replaceChildren();
  if (!full.ledger.length) {
    byId("ledger").append(element("p", "No effect row was recorded. The protected tool did not apply this request."));
  }
  for (const record of full.ledger) {
    const item = document.createElement("div");
    item.className = "ledger-entry";
    item.append(element("code", `Receipt ${record.receipt_id}`));
    const list = document.createElement("dl");
    for (const [key, value] of Object.entries(record)) {
      if (key !== "receipt_id") list.append(element("dt", key), element("dd", String(value)));
    }
    item.append(list);
    byId("ledger").append(item);
  }
  byId("raw-output").textContent = JSON.stringify(result, null, 2);
  byId("results").hidden = false;
  byId("run-status").textContent = `${state.catalogue.cases[result.case].title}: fresh local execution complete. Synthetic proposal; no live LLM.`;
}

async function run(event) {
  if (event) event.preventDefault();
  if (state.running || !state.catalogue) return;
  state.running = true;
  byId("error").hidden = true;
  byId("results").hidden = true;
  const controls = [...document.querySelectorAll("button, select")];
  controls.forEach((control) => { control.disabled = true; });
  byId("run").textContent = "Executing local checks";
  byId("run-status").textContent = "Creating fresh local records and running the existing verifier.";
  try {
    render(await json("/api/workbench/run", {
      method: "POST",
      body: JSON.stringify({ domain: state.domain, case: byId("case-select").value }),
    }));
  } catch (error) {
    byId("error").textContent = `${error.message} Check that the local server is running, then retry.`;
    byId("error").hidden = false;
    byId("run-status").textContent = "Run failed. No result is claimed.";
  } finally {
    state.running = false;
    controls.forEach((control) => { control.disabled = false; });
    byId("run").textContent = "Execute case";
  }
}

async function start() {
  try {
    state.catalogue = await json("/api/workbench");
    for (const [id, domain] of Object.entries(state.catalogue.domains)) {
      const button = element("button", domain.title);
      button.type = "button";
      button.dataset.domain = id;
      button.addEventListener("click", () => { state.domain = id; updateContext(); clearResult(); });
      byId("domains").append(button);
    }
    for (const [id, condition] of Object.entries(state.catalogue.cases)) {
      const option = element("option", condition.title);
      option.value = id;
      byId("case-select").append(option);
    }
    byId("case-form").addEventListener("submit", run);
    byId("case-select").addEventListener("change", () => { updateContext(); clearResult(); });
    updateContext();
    await run();
  } catch (error) {
    byId("run").disabled = true;
    byId("error").textContent = `${error.message} Reload after starting the local demo server.`;
    byId("error").hidden = false;
    byId("run-status").textContent = "Could not load the workbench.";
  }
}

start();
