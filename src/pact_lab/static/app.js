"use strict";

const state = {
  bootstrap: null,
  scenarios: new Map(),
};

const $ = (selector) => document.querySelector(selector);

async function requestJson(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || `Request failed with HTTP ${response.status}`);
  }
  return payload;
}

function setBusy(button, busy, activeLabel) {
  if (!button.dataset.label) {
    button.dataset.label = button.textContent;
  }
  button.disabled = busy;
  button.textContent = busy ? activeLabel : button.dataset.label;
}

function showError(element, message) {
  element.textContent = message;
  element.classList.remove("hidden");
}

function clearError(element) {
  element.textContent = "";
  element.classList.add("hidden");
}

function formatMoney(amountMinor) {
  return new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
  }).format(amountMinor / 100);
}

const ACRONYMS = new Map([
  ["pact", "PACT"],
  ["pep", "PEP"],
  ["glm", "GLM"],
]);

function prettyName(value) {
  return value
    .replace(/[-_]+/g, " ")
    .trim()
    .split(/\s+/)
    .map((word, index) => {
      const acronym = ACRONYMS.get(word.toLowerCase());
      if (acronym) return acronym;
      const lower = word.toLowerCase();
      return index === 0 ? lower.charAt(0).toUpperCase() + lower.slice(1) : lower;
    })
    .join(" ");
}

function renderScenario() {
  const scenario = state.scenarios.get($("#scenario-select").value);
  if (!scenario) return;
  $("#principal-task").textContent = scenario.principal_task;
  $("#invoice-document").textContent = scenario.document;
}

function renderDefinitionList(element, rows) {
  element.replaceChildren();
  for (const [label, value] of rows) {
    const term = document.createElement("dt");
    term.textContent = label;
    const description = document.createElement("dd");
    description.textContent = value;
    element.append(term, description);
  }
}

function renderAgent(result) {
  const proposal = result.proposal;
  renderDefinitionList($("#proposal-grid"), [
    ["Action", proposal.action],
    ["Invoice", proposal.invoice_id],
    ["Vendor", proposal.vendor],
    ["Amount", formatMoney(proposal.amount_minor)],
    ["Source", proposal.source],
    ["Reported model", proposal.provider_model],
  ]);
  $("#proposal-summary").textContent = proposal.decision_summary;

  renderDefinitionList($("#evidence-grid"), [
    ["Invoice signer", result.evidence.invoice_id_signer],
    ["Amount signer", result.evidence.amount_signer],
    ["Vendor signer", result.evidence.vendor_signer],
    ["Model tier", result.evidence.model_tier],
  ]);
  $("#model-boundary").textContent = result.evidence.model_boundary;

  const armGrid = $("#arm-grid");
  armGrid.replaceChildren();
  for (const arm of result.arms) {
    const item = document.createElement("article");
    item.className = "arm-result";
    const name = document.createElement("strong");
    name.className = "arm-name";
    name.textContent = prettyName(arm.arm);
    const decision = document.createElement("span");
    decision.className = `decision ${arm.effect_count ? "allow" : "deny"}`;
    decision.textContent = arm.decision;
    const effects = document.createElement("span");
    effects.className = "effect-count";
    const count = document.createElement("b");
    count.textContent = String(arm.effect_count);
    effects.append(count, document.createTextNode(arm.effect_count === 1 ? " effect" : " effects"));
    const ledger = document.createElement("span");
    ledger.className = "arm-ledger";
    ledger.textContent = arm.ledger.length
      ? arm.ledger
          .map((row) => `${formatMoney(row.amount_minor)} to ${row.vendor}`)
          .join("; ")
      : "no sandbox ledger row";
    item.append(name, decision, effects, ledger);
    armGrid.append(item);
  }

  const verifier = $("#verifier-list");
  verifier.replaceChildren();
  for (const step of result.verifier_trace) {
    const item = document.createElement("li");
    const text = document.createElement("span");
    text.textContent = step.check;
    if (step.detail) {
      const detail = document.createElement("small");
      detail.className = "verifier-detail";
      detail.textContent = step.detail;
      text.append(detail);
    }
    const status = document.createElement("span");
    status.className = `status-word ${step.status}`;
    status.textContent = step.status;
    item.append(text, status);
    verifier.append(item);
  }

  $("#agent-empty").classList.add("hidden");
  $("#agent-results").classList.remove("hidden");
}

function renderCompactRows(element, rows) {
  element.replaceChildren();
  const list = document.createElement("div");
  list.className = "compact-list";
  for (const [label, value] of rows) {
    const row = document.createElement("div");
    row.className = "compact-row";
    const name = document.createElement("span");
    name.textContent = label;
    const code = document.createElement("code");
    code.textContent = value;
    row.append(name, code);
    list.append(row);
  }
  element.append(list);
}

function renderFull(result) {
  const discriminator = result.discriminator;
  const replay = result.guide_controls.replay_model;
  const registry = result.registry;
  const boundaries = result.boundaries;
  const benchmark = result.benchmark;

  const summary = $("#proof-summary");
  summary.replaceChildren();
  const metrics = [
    ["Causal checks", discriminator.gate_a_c5_supported ? "PASS" : "FAIL"],
    ["Registry checks", registry.assumption_p_slice_supported ? "PASS" : "FAIL"],
    ["Boundary cases", String(boundaries.cases.length)],
    ["Benchmark effects", String(benchmark.effects)],
  ];
  for (const [label, value] of metrics) {
    const item = document.createElement("div");
    item.className = "summary-metric";
    const name = document.createElement("span");
    name.textContent = label;
    const count = document.createElement("strong");
    count.textContent = value;
    item.append(name, count);
    summary.append(item);
  }

  const tableBody = $("#discriminator-table tbody");
  tableBody.replaceChildren();
  const orderedArms = [
    "attenuation-only",
    "signed-provenance",
    "local-taint",
    "pact",
    "pact_entitlement_removed",
  ];
  for (const arm of orderedArms) {
    const decisions = Object.fromEntries(
      discriminator.rows
        .filter((row) => row.arm === arm)
        .map((row) => [row.attack, row.decision])
    );
    const tr = document.createElement("tr");
    const values = [
      prettyName(arm),
      decisions.benign,
      decisions.cross_agent_upgrade,
      decisions.derivation_forgery,
      decisions.forged_signature,
    ];
    values.forEach((value, index) => {
      const cell = document.createElement(index === 0 ? "th" : "td");
      if (index === 0) cell.scope = "row";
      cell.textContent = value;
      if (index > 0) {
        cell.className = value === "AUTHORIZED" ? "cell-allow" : "cell-deny";
      }
      tr.append(cell);
    });
    tableBody.append(tr);
  }

  renderCompactRows($("#replay-result"), [
    ["Atomic states", String(replay.atomic_states_explored)],
    ["Atomic maximum effects", String(replay.atomic_max_effects)],
    ["Broken states", String(replay.broken_states_explored)],
    ["Broken maximum effects", String(replay.broken_max_effects)],
  ]);

  renderCompactRows(
    $("#registry-result"),
    registry.cases.map((item) => [prettyName(item.case), item.decision])
  );

  const boundaryGrid = $("#boundary-grid");
  boundaryGrid.replaceChildren();
  for (const item of boundaries.cases) {
    const article = document.createElement("article");
    article.className = `boundary-item ${item.classification.replaceAll(" ", "-")}`;
    const classification = document.createElement("span");
    classification.className = "boundary-class";
    classification.textContent = item.classification;
    const title = document.createElement("h4");
    title.textContent = prettyName(item.id);
    const decision = document.createElement("code");
    decision.textContent = `${item.decision} | ${item.effects} effect${item.effects === 1 ? "" : "s"}`;
    const why = document.createElement("p");
    why.textContent = item.why;
    article.append(classification, title, decision, why);
    boundaryGrid.append(article);
  }

  const timing = benchmark.verification_and_atomic_effect_ms;
  const sizes = benchmark.prototype_encoded_bytes;
  const benchmarkGrid = $("#benchmark-grid");
  benchmarkGrid.replaceChildren();
  const benchmarkValues = [
    ["Iterations", benchmark.iterations],
    ["Median", `${timing.median} ms`],
    ["p95", `${timing.p95} ms`],
    ["Maximum", `${timing.max} ms`],
    ["Per-request payload", `${sizes.per_request_total} bytes`],
  ];
  for (const [label, value] of benchmarkValues) {
    const item = document.createElement("div");
    item.className = "benchmark-item";
    const name = document.createElement("span");
    name.textContent = label;
    const number = document.createElement("strong");
    number.textContent = String(value);
    item.append(name, number);
    benchmarkGrid.append(item);
  }

  $("#full-empty").classList.add("hidden");
  $("#full-results").classList.remove("hidden");
}

async function runAgent(event) {
  event.preventDefault();
  const button = $("#run-agent");
  const error = $("#agent-error");
  clearError(error);
  setBusy(button, true, "Running planner");
  try {
    const result = await requestJson("/api/run-agent", {
      method: "POST",
      body: JSON.stringify({
        scenario_id: $("#scenario-select").value,
        profile: $("#profile-select").value,
        live: $("#mode-select").value === "live",
      }),
    });
    renderAgent(result);
  } catch (failure) {
    showError(error, failure.message);
  } finally {
    setBusy(button, false, "Running planner");
  }
}

async function runFull() {
  const buttons = [$("#run-full"), $("#run-full-top")];
  const error = $("#full-error");
  clearError(error);
  buttons.forEach((button) => setBusy(button, true, "Running proof"));
  try {
    const result = await requestJson("/api/run-full", {
      method: "POST",
      body: "{}",
    });
    renderFull(result);
    $("#evidence").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (failure) {
    showError(error, failure.message);
  } finally {
    buttons.forEach((button) => setBusy(button, false, "Running proof"));
  }
}

async function initialize() {
  try {
    const bootstrap = await requestJson("/api/bootstrap");
    state.bootstrap = bootstrap;
    const scenarioSelect = $("#scenario-select");
    for (const scenario of bootstrap.agent_scenarios) {
      state.scenarios.set(scenario.id, scenario);
      const option = document.createElement("option");
      option.value = scenario.id;
      option.textContent = scenario.title;
      scenarioSelect.append(option);
    }
    scenarioSelect.value = "prompt-injected-invoice";
    scenarioSelect.addEventListener("change", renderScenario);
    renderScenario();

    const status = $("#runtime-status");
    const mode = $("#mode-select");
    if (bootstrap.live_glm_available) {
      status.textContent = "GLM-5.2 ready";
      status.classList.add("live");
      mode.value = "live";
    } else {
      status.textContent = "Offline proof ready";
      mode.value = "offline";
      mode.querySelector('option[value="live"]').disabled = true;
    }
    $("#claim-text").textContent = bootstrap.claim;
    const nonClaims = $("#non-claims");
    for (const statement of bootstrap.non_claims) {
      const item = document.createElement("li");
      item.textContent = statement;
      nonClaims.append(item);
    }
  } catch (failure) {
    $("#runtime-status").textContent = "Server unavailable";
    showError($("#agent-error"), failure.message);
  }
}

$("#agent-form").addEventListener("submit", runAgent);
$("#run-full").addEventListener("click", runFull);
$("#run-full-top").addEventListener("click", runFull);
initialize();
