"use strict";

const byId = id => document.getElementById(id);
const main = document.querySelector("main");
const controller = new AbortController();
let key, options, deadline, timer;
let ended = false;

function describe(state, label, title, hint) {
  main.dataset.state = state;
  byId("step").textContent = label;
  byId("title").textContent = title;
  byId("hint").textContent = hint;
  for (const id of ["enroll", "approve", "deny"]) {
    const visible = id === state || (id === "deny" && !ended && state !== "sending");
    byId(id).disabled = !visible;
    byId(id).hidden = !visible;
  }
}

async function post(path, payload) {
  const headers = {"Content-Type": "application/json"};
  if (key) headers["X-Lab-Key"] = key;
  const response = await fetch(path, {
    method: "POST", headers, body: JSON.stringify(payload), credentials: "omit",
    cache: "no-store", redirect: "error", mode: "same-origin"
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "closed");
  return result;
}

function finish(ok, title, hint) {
  if (ended) return;
  ended = true;
  clearInterval(timer);
  controller.abort();
  if (!ok && key) post("/deny", {}).catch(() => {});
  key = options = null;
  byId("timer").textContent = "Closed";
  byId("code").textContent = "••• •••";
  byId("compare").textContent = "This test request is closed. No further action is possible.";
  describe(ok ? "verified" : "denied", ok ? "Verified by Linux" : "Request closed", title, hint);
}

function tick() {
  const left = Math.ceil((deadline - performance.now()) / 1000);
  if (left <= 0) return finish(false, "Time expired", "Start a new trial from the terminal.");
  byId("timer").textContent = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
}

function fail(error) {
  const message = error.message === "backup"
    ? "This lab requires a single-device passkey. On Windows choose Windows Hello on this device."
    : "The request was cancelled, expired or could not be verified. Start a new trial from the terminal.";
  finish(false, "Approval not granted", message);
}

async function start() {
  if (!window.isSecureContext || window !== window.top ||
      !window.PublicKeyCredential?.parseCreationOptionsFromJSON ||
      !PublicKeyCredential.parseRequestOptionsFromJSON || !PublicKeyCredential.prototype.toJSON) {
    return finish(false, "Browser unavailable", "Open the terminal link directly in a recent Edge or Chrome.");
  }
  const session = await post("/start", {});
  key = session.key;
  for (const field of ["host", "account", "service", "code", "user"]) {
    byId(field).textContent = session[field];
  }
  byId("identity").hidden = false;
  deadline = performance.now() + session.remaining;
  timer = setInterval(tick, 250);
  options = PublicKeyCredential.parseCreationOptionsFromJSON(session.options);
  describe("enroll", "01 / 02   ·   Registration", "Create a test passkey",
    "Choose Windows Hello on this device. The passkey can remain on the device after Linux discards this session.");
  tick();
}

async function perform(step) {
  if (ended || step !== main.dataset.state) return;
  const creating = step === "enroll";
  describe("waiting", "Waiting for your device", "Confirm on your device",
    "Follow the system prompt. You can cancel at any time.");
  const params = {publicKey: options, signal: controller.signal};
  const credential = creating
    ? await navigator.credentials.create(params)
    : await navigator.credentials.get(params);
  if (ended) return;
  describe("sending", "Checking response", "Verifying in Linux", "Waiting for the local verifier.");
  const result = await post("/" + step, credential.toJSON());
  if (ended) return;
  if (creating && result.state === "approve") {
    options = PublicKeyCredential.parseRequestOptionsFromJSON(result.options);
    describe("approve", "02 / 02   ·   Authentication", "Approve this request?",
      "Compare the six digits with your terminal. If they match, approve and choose the test passkey below.");
  } else if (!creating && result.state === "verified") {
    finish(true, "Signature verified", "Linux verified the registered key and user verification for this request. No system access was granted.");
  } else {
    throw new Error("Unexpected state");
  }
}

for (const step of ["enroll", "approve"]) {
  byId(step).addEventListener("click", () => perform(step).catch(fail));
}
byId("deny").addEventListener("click", () => finish(false, "Request declined", "No system access was granted."));
start().catch(fail);
