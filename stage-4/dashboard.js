"use strict";

const test = (id) => document.querySelector(`[data-testid="${id}"]`);
const fleet = document.getElementById("fleet");
const form = document.getElementById("access");
const selector = test("exposures-ecosystem");
const exposures = test("exposures");
const authError = test("dashboard-error");
const notice = document.getElementById("notice");
const open = test("dashboard-open");
let activeToken = null;
let requestSequence = 0;

const summaryFields = {
  day: "summary-day",
  open_exposures: "summary-open-exposures",
  overdue: "summary-overdue",
  exploited_open: "summary-exploited-open",
  risk: "summary-risk",
};

function clearFleet() {
  fleet.hidden = true;
  exposures.replaceChildren();
  for (const id of Object.values(summaryFields)) {
    test(id).textContent = "";
  }
}

function exactJSON(text) {
  // The API's decimal integers can be larger than JavaScript's safe integer range.
  const tokens = /"(?:[^"\\]|\\[\s\S])*"|-?[0-9]+/gu;
  return JSON.parse(text.replace(tokens, (token) => token.startsWith('"') ? token : `"${token}"`));
}

async function read(path, token) {
  const response = await fetch(path, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (!response.ok) {
    const error = new Error("Could not load the fleet.");
    error.status = response.status;
    throw error;
  }
  return exactJSON(await response.text());
}

function cell(row, id, text) {
  const node = row.insertCell();
  node.textContent = text;
  if (id) node.dataset.testid = id;
  return node;
}

function render(summary, result) {
  for (const [field, id] of Object.entries(summaryFields)) {
    test(id).textContent = summary[field];
  }
  const rows = document.createDocumentFragment();
  for (const exposure of result.exposures) {
    const row = document.createElement("tr");
    const id = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
    const state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
    row.dataset.testid = id;
    cell(row, null, exposure.deployment_id);
    cell(row, null, exposure.advisory_id);
    cell(row, `${id}-package`, `${exposure.ecosystem} ${exposure.package}`);
    cell(row, `${id}-version`, exposure.version);
    cell(row, `${id}-due`, exposure.fix_by);
    const badge = document.createElement("span");
    badge.className = `state ${state}`;
    badge.textContent = state;
    cell(row, `${id}-state`, "").append(badge);
    rows.append(row);
  }
  exposures.replaceChildren(rows);
  document.getElementById("empty").hidden = result.exposures.length > 0;
  document.getElementById("more").hidden = !result.has_more;
  fleet.hidden = false;
}

async function load(token, opening) {
  const sequence = ++requestSequence;
  authError.hidden = true;
  notice.hidden = false;
  notice.textContent = "Loading fleet data…";
  open.disabled = opening;
  if (opening) clearFleet();
  const params = new URLSearchParams({ limit: "50" });
  if (selector.value) params.set("ecosystem", selector.value);
  try {
    // Summary requires ops access, so a team token never renders a partial fleet.
    const summary = await read("/summary", token);
    const result = await read(`/exposures?${params}`, token);
    if (sequence !== requestSequence) return;
    activeToken = token;
    render(summary, result);
    notice.hidden = true;
  } catch (error) {
    if (sequence !== requestSequence) return;
    clearFleet();
    activeToken = null;
    if (error.status === 401 || error.status === 403) {
      authError.textContent = "Enter a valid operations token to view the fleet.";
      authError.hidden = false;
      notice.hidden = true;
    } else {
      notice.textContent = "Fleet data could not be loaded. Open the fleet again to retry.";
    }
  } finally {
    if (sequence === requestSequence) open.disabled = false;
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  load(test("dashboard-token").value, true);
});
test("dashboard-refresh").addEventListener("click", () => {
  if (activeToken !== null) load(activeToken, false);
});
selector.addEventListener("change", () => {
  if (activeToken !== null) load(activeToken, false);
});
