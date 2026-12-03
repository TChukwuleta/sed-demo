import { generateSecretKey, getPublicKey, finalizeEvent } from "nostr-tools/pure";
import { decode as nip19Decode, npubEncode } from "nostr-tools/nip19";
import { hexToBytes, bytesToHex } from "@noble/hashes/utils.js";
import { buildCapabilitySignal, parseCapabilitySignal, isSignalLive } from "https://cdn.jsdelivr.net/npm/@openbitcoin-africa/sed-sdk@0.2.0/dist/sed/signal.js";
import { buildAttestation, parseAttestation } from "https://cdn.jsdelivr.net/npm/@openbitcoin-africa/sed-sdk@0.2.0/dist/sed/attestation.js";
import { buildRevocation, parseRevocation, isOpkRevoked } from "https://cdn.jsdelivr.net/npm/@openbitcoin-africa/sed-sdk@0.2.0/dist/sed/revocation.js";
import { evaluateTrust } from "https://cdn.jsdelivr.net/npm/@openbitcoin-africa/sed-sdk@0.2.0/dist/sed/reputation.js";
import { isEventSignatureValid } from "https://cdn.jsdelivr.net/npm/@openbitcoin-africa/sed-sdk@0.2.0/dist/sed/verify.js";
import { createRelayPool, publishEvent, fetchEvents } from "https://cdn.jsdelivr.net/npm/@openbitcoin-africa/sed-sdk@0.2.0/dist/sed/relay.js";
import { fetchAttestationsAbout } from "https://cdn.jsdelivr.net/npm/@openbitcoin-africa/sed-sdk@0.2.0/dist/sed/fetch.js";

const DAY = 60 * 60 * 24;

// This is a real multi-page site now: index.html, publish.html, attest.html
// and trust.html are separate documents, each loading this same app.js fresh.
// A plain page load has no memory of the last one, so anything that should
// survive a click from one page to another (your key, your relay list, your
// anchors, the log) is kept in sessionStorage instead of just a JS variable.
// It's cleared when you close the tab, and it never leaves your browser.
const STORE_PREFIX = "sed_playground_";
function loadJSON(key, fallback) {
  try {
    const raw = sessionStorage.getItem(STORE_PREFIX + key);
    return raw === null ? fallback : JSON.parse(raw);
  } catch {
    return fallback;
  }
}
function saveJSON(key, value) {
  try { sessionStorage.setItem(STORE_PREFIX + key, JSON.stringify(value)); } catch { /* ignore */ }
}
function clearStored(key) {
  try { sessionStorage.removeItem(STORE_PREFIX + key); } catch { /* ignore */ }
}

// Wire a click handler only if the element actually exists on this page.
// app.js is shared by every page, but each page only has a slice of the
// elements, so this is how one file can safely serve all four.
function on(id, event, handler) {
  const e = document.getElementById(id);
  if (e) e.addEventListener(event, handler);
  return e;
}

const logEl = document.getElementById("log");
function appendLogLine(text, kind, atMs) {
  if (!logEl) return;
  const line = document.createElement("div");
  line.className = "log-line" + (kind ? " " + kind : "");
  const t = document.createElement("span");
  t.className = "t";
  t.textContent = new Date(atMs || Date.now()).toLocaleTimeString();
  line.appendChild(t);
  line.appendChild(document.createTextNode(text));
  logEl.appendChild(line);
  logEl.scrollTop = logEl.scrollHeight;
}
function log(text, kind) {
  appendLogLine(text, kind);
  const stored = loadJSON("log", []);
  stored.push({ t: Date.now(), text, kind: kind || null });
  while (stored.length > 300) stored.shift();
  saveJSON("log", stored);
}
for (const entry of loadJSON("log", [])) appendLogLine(entry.text, entry.kind, entry.t);

function short(hex) { return hex.slice(0, 10) + "…" + hex.slice(-6); }
function splitList(raw) { return raw.split(",").map((s) => s.trim()).filter(Boolean); }
function isHex64(s) { return /^[0-9a-f]{64}$/i.test(s); }
function el(tag, className, text) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.textContent = text;
  return e;
}

// Wrap a button's click handler so clicking it is never silent: the button
// itself shows it's working (disabled, label swapped) for the whole async
// call, then always goes back, success or failure. The function passed in
// is expected to either throw (with a human-readable message) or resolve
// to a short summary string; either way that verdict is written right next
// to the button, in addition to the full detail already going to the log.
function withBusy(btn, busyLabel, fn, statusEl) {
  return async () => {
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = busyLabel;
    if (statusEl) { statusEl.textContent = ""; statusEl.className = "action-status"; }
    try {
      const result = await fn();
      if (statusEl) {
        statusEl.textContent = result || "Done.";
        statusEl.classList.add("ok");
      }
    } catch (err) {
      const msg = err && err.message ? err.message : String(err);
      log(`Error: ${msg}`, "bad");
      if (statusEl) {
        statusEl.textContent = msg;
        statusEl.classList.add("bad");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = original;
    }
  };
}

// ---------- identity ----------
let mySk = null, myPk = null;

function renderIdentityUI() {
  const pubEl = document.getElementById("my-pubkey");
  if (!pubEl) return; // this page doesn't show identity (only index.html does)
  if (mySk) {
    pubEl.textContent = myPk;
    document.getElementById("my-npub").textContent = npubEncode(myPk);
    document.getElementById("identity-setup").style.display = "none";
    document.getElementById("identity-active").style.display = "block";
  } else {
    document.getElementById("identity-setup").style.display = "block";
    document.getElementById("identity-active").style.display = "none";
  }
}

function applyIdentity(sk, { announce } = { announce: true }) {
  mySk = sk;
  myPk = getPublicKey(sk);
  saveJSON("sk", bytesToHex(sk));
  renderIdentityUI();
  if (announce) log(`Signing as ${short(myPk)}`, "ok");
}

function resolveKeyInput(raw) {
  raw = raw.trim();
  if (!raw) return generateSecretKey();
  if (/^nsec1[a-z0-9]+$/i.test(raw)) {
    const decoded = nip19Decode(raw);
    if (decoded.type !== "nsec") throw new Error("that is not an nsec key");
    return decoded.data;
  }
  if (isHex64(raw)) return hexToBytes(raw.toLowerCase());
  throw new Error("paste an nsec1… key or a 64-character hex secret key, or leave it blank");
}

on("use-key-btn", "click", () => {
  try {
    applyIdentity(resolveKeyInput(document.getElementById("key-input").value));
  } catch (err) {
    log(`Could not use that key: ${err.message}`, "bad");
  }
});
on("gen-key-btn", "click", () => applyIdentity(generateSecretKey()));
on("change-key-btn", "click", () => {
  mySk = null;
  myPk = null;
  clearStored("sk");
  saveJSON("has_published", false);
  const keyInput = document.getElementById("key-input");
  if (keyInput) keyInput.value = "";
  renderIdentityUI();
  const revokeBtn = document.getElementById("revoke-btn");
  if (revokeBtn) revokeBtn.disabled = true;
  log("Cleared identity. Set up a new one to keep going.");
});

for (const btn of document.querySelectorAll(".copy-btn")) {
  btn.addEventListener("click", async () => {
    const text = document.getElementById(btn.getAttribute("data-copy")).textContent;
    try {
      await navigator.clipboard.writeText(text);
      const original = btn.textContent;
      btn.textContent = "copied";
      setTimeout(() => { btn.textContent = original; }, 1200);
    } catch {
      log("Couldn't copy to clipboard in this browser, select the text by hand instead.", "bad");
    }
  });
}

function requireReady() {
  if (!mySk) throw new Error("Set up an identity first, on the Home page.");
  if (!pool || !relays.length) throw new Error("No relays connected.");
}

function summarizePublish(outcomes) {
  const okCount = outcomes.filter((o) => o.ok).length;
  if (okCount === 0) {
    throw new Error(`Rejected by all ${outcomes.length} relay(s): ${outcomes.map((o) => o.reason).join("; ")}`);
  }
  if (okCount < outcomes.length) {
    const failed = outcomes.filter((o) => !o.ok).map((o) => `${o.relay} (${o.reason})`).join(", ");
    return `Published to ${okCount}/${outcomes.length} relay(s). Rejected by: ${failed}.`;
  }
  return `Published to all ${okCount} relay(s).`;
}

// ---------- relays ----------
let relays = loadJSON("relays", ["wss://nos.lol", "wss://relay.damus.io", "wss://relay.primal.net"]);
const relayDots = {};
let pool;

function renderRelayList() {
  const container = document.getElementById("relay-list");
  if (!container) return;
  container.innerHTML = "";
  for (const url of relays) {
    const pill = el("div", "pill");
    const dot = el("span", "dot pending");
    relayDots[url] = dot;
    pill.appendChild(dot);
    pill.appendChild(document.createTextNode(url.replace("wss://", "")));
    const remove = el("span", "pill-remove", "×");
    remove.addEventListener("click", () => removeRelay(url));
    pill.appendChild(remove);
    container.appendChild(pill);
  }
}

async function connectRelay(url) {
  try {
    await pool.ensureRelay(url);
    if (relayDots[url]) relayDots[url].className = "dot ok";
  } catch {
    if (relayDots[url]) relayDots[url].className = "dot bad";
  }
}

function connectAllRelays() {
  for (const url of relays) connectRelay(url);
}

function addRelay(raw) {
  const url = raw.trim();
  if (!/^wss?:\/\/.+/i.test(url)) { log("Relay URL must start with wss:// (or ws://).", "bad"); return; }
  if (relays.includes(url)) { log("Already in your relay list."); return; }
  relays.push(url);
  saveJSON("relays", relays);
  renderRelayList();
  connectRelay(url);
  log(`Added relay ${url}`, "ok");
}

function removeRelay(url) {
  relays = relays.filter((r) => r !== url);
  saveJSON("relays", relays);
  delete relayDots[url];
  renderRelayList();
  try { pool.close([url]); } catch { /* ignore */ }
  log(`Removed relay ${url}`);
}

on("add-relay-btn", "click", () => {
  const input = document.getElementById("relay-input");
  addRelay(input.value);
  input.value = "";
});

// ---------- publish / revoke signal ----------
async function doPublishSignal() {
  requireReady();
  const nip05 = document.getElementById("f-nip05").value.trim();
  const regions = splitList(document.getElementById("f-regions").value).map((s) => s.toUpperCase());
  const currencies = splitList(document.getElementById("f-currencies").value).map((s) => s.toUpperCase());
  const rails = splitList(document.getElementById("f-rails").value);
  const capacityTier = document.getElementById("f-tier").value.trim();
  const days = Math.min(Math.max(Number(document.getElementById("f-expires").value) || 90, 1), 90);
  const endpointUrl = document.getElementById("f-endpoint-url").value.trim();
  const endpointPort = Number(document.getElementById("f-endpoint-port").value) || 443;
  const now = Math.floor(Date.now() / 1000);

  let template;
  try {
    template = buildCapabilitySignal({
      nip05, regions, currencies, rails, capacityTier,
      expiration: now + days * DAY,
      endpoint: { url: endpointUrl, port: endpointPort },
      createdAt: now,
    });
  } catch (err) {
    throw new Error(`Could not build that signal: ${err.message}`);
  }

  const signed = finalizeEvent(template, mySk);
  const parsed = parseCapabilitySignal(signed);
  log(`Signed your capability signal. Parses: ${parsed.ok}. Signature genuine: ${isEventSignatureValid(signed)}.`, parsed.ok ? "ok" : "bad");
  if (!parsed.ok) throw new Error(`Signed event did not parse back as valid: ${parsed.errors.join("; ")}`);
  log("Publishing to relays…");
  const outcomes = await publishEvent(pool, relays, signed);
  for (const o of outcomes) log(`  ${o.ok ? "✓" : "✗"} ${o.relay}: ${o.ok ? "accepted" : o.reason}`, o.ok ? "ok" : "bad");
  const summary = summarizePublish(outcomes);
  saveJSON("has_published", true);
  const revokeBtn = document.getElementById("revoke-btn");
  if (revokeBtn) revokeBtn.disabled = false;
  return summary;
}

async function doRevokeSignal() {
  requireReady();
  const reason = document.getElementById("f-revoke-reason").value.trim();
  const template = buildRevocation({ revokedOpk: myPk, reason: reason || undefined });
  const signed = finalizeEvent(template, mySk);
  log("Signed a revocation for your own capability signal. Publishing…");
  const outcomes = await publishEvent(pool, relays, signed);
  for (const o of outcomes) log(`  ${o.ok ? "✓" : "✗"} ${o.relay}: ${o.ok ? "accepted" : o.reason}`, o.ok ? "ok" : "bad");
  return summarizePublish(outcomes);
}

const publishSignalBtn = document.getElementById("publish-signal-btn");
if (publishSignalBtn) {
  const statusEl = document.getElementById("publish-signal-status");
  publishSignalBtn.addEventListener("click", withBusy(publishSignalBtn, "Publishing…", doPublishSignal, statusEl));
}
const revokeBtnEl = document.getElementById("revoke-btn");
if (revokeBtnEl) {
  const statusEl = document.getElementById("revoke-status");
  revokeBtnEl.addEventListener("click", withBusy(revokeBtnEl, "Revoking…", doRevokeSignal, statusEl));
  if (loadJSON("has_published", false)) revokeBtnEl.disabled = false;
}

// ---------- discovery ----------
let discovered = [];

async function doScanDiscovery() {
  if (!pool || !relays.length) throw new Error("No relays connected.");
  log("Scanning relays for capability signals (kind 30078)…");
  const [signalEvents, revocationEvents] = await Promise.all([
    fetchEvents(pool, relays, { kinds: [30078] }),
    fetchEvents(pool, relays, { kinds: [30080] }),
  ]);

  const revocations = [];
  for (const ev of revocationEvents) {
    const r = parseRevocation(ev);
    if (r.ok) revocations.push(r.value);
  }

  const byOpk = new Map();
  let bad = 0;
  for (const ev of signalEvents) {
    const parsed = parseCapabilitySignal(ev);
    if (!parsed.ok) { bad++; continue; }
    const sig = parsed.value;
    const prev = byOpk.get(sig.opk);
    if (!prev || sig.createdAt > prev.createdAt) byOpk.set(sig.opk, sig);
  }

  const now = Math.floor(Date.now() / 1000);
  discovered = Array.from(byOpk.values())
    .map((sig) => ({
      signal: sig,
      live: isSignalLive(sig, now),
      revoked: isOpkRevoked(sig.opk, sig.opk, revocations),
    }))
    .sort((a, b) => b.signal.createdAt - a.signal.createdAt);

  const summary = `Found ${discovered.length} valid capability signal(s)${bad ? ` (ignored ${bad} malformed event(s))` : ""}.`;
  log(summary, "ok");
  renderDiscovery();
  return summary;
}

function renderDiscovery() {
  const container = document.getElementById("discovery-list");
  if (!container) return;
  const showExpired = document.getElementById("show-expired").checked;
  container.innerHTML = "";
  const visible = discovered.filter((d) => showExpired || d.live);
  if (!visible.length) {
    container.appendChild(el("p", "hint", "Nothing to show yet. Scan the relays above, or publish a signal first."));
    return;
  }
  for (const d of visible) {
    const s = d.signal;
    const item = el("div", "discovery-item" + (d.live ? "" : " expired"));
    const top = el("div", "discovery-top");
    const left = document.createElement("div");
    const titleRow = el("div");
    titleRow.appendChild(el("strong", null, s.nip05 || "(no nip05 given)"));
    if (d.revoked) titleRow.appendChild(el("span", "badge bad", " revoked"));
    if (!d.live) titleRow.appendChild(el("span", "badge warn", " expired"));
    left.appendChild(titleRow);
    left.appendChild(el("div", "discovery-meta",
      `regions: ${s.regions.join(", ") || "—"} · currencies: ${s.currencies.join(", ") || "—"} · rails: ${s.rails.join(", ") || "—"} · tier: ${s.capacityTier || "—"}`));
    left.appendChild(el("div", "discovery-meta mono", s.opk));
    top.appendChild(left);

    const btnRow = el("div", "row-tight");
    const useBtn = el("button", "small-btn", "Use as subject");
    useBtn.addEventListener("click", () => {
      saveJSON("selected_subject", s.opk);
      log(`Selected ${short(s.opk)}: it'll be filled in as subject when you open Attest, and as candidate when you open Trust.`);
    });
    const anchorBtn = el("button", "small-btn", "Add as anchor");
    anchorBtn.addEventListener("click", () => addAnchor(s.opk));
    btnRow.appendChild(useBtn);
    btnRow.appendChild(anchorBtn);
    top.appendChild(btnRow);

    item.appendChild(top);
    container.appendChild(item);
  }
}

const scanBtnEl = document.getElementById("scan-btn");
if (scanBtnEl) {
  const statusEl = document.getElementById("scan-status");
  scanBtnEl.addEventListener("click", withBusy(scanBtnEl, "Scanning…", doScanDiscovery, statusEl));
}
on("show-expired", "change", renderDiscovery);

// ---------- anchors ----------
let anchors = loadJSON("anchors", []);

function renderAnchors() {
  const container = document.getElementById("anchor-list");
  if (!container) return; // anchors only show on trust.html
  container.innerHTML = "";
  if (!anchors.length) {
    container.appendChild(el("p", "hint", "No anchors yet, nobody to measure distance from. Add your own key or a pubkey you trust."));
    return;
  }
  for (const pk of anchors) {
    const pill = el("div", "pill");
    pill.appendChild(el("span", "mono", short(pk)));
    const remove = el("span", "pill-remove", "×");
    remove.addEventListener("click", () => {
      anchors = anchors.filter((a) => a !== pk);
      saveJSON("anchors", anchors);
      renderAnchors();
    });
    pill.appendChild(remove);
    container.appendChild(pill);
  }
}

function addAnchor(raw) {
  const pk = raw.trim().toLowerCase();
  if (!isHex64(pk)) { log("That doesn't look like a 64-character hex pubkey.", "bad"); return; }
  if (anchors.includes(pk)) { log("Already an anchor."); return; }
  anchors.push(pk);
  saveJSON("anchors", anchors);
  renderAnchors();
  log(`Added ${short(pk)} as an anchor.`, "ok");
}

on("anchor-add-btn", "click", () => {
  const input = document.getElementById("anchor-input");
  addAnchor(input.value);
  input.value = "";
});
on("anchor-add-me-btn", "click", () => {
  if (!myPk) { log("Set up your identity first, on the Home page.", "bad"); return; }
  addAnchor(myPk);
});

// ---------- attest ----------
async function doPublishAttestation() {
  requireReady();
  const subject = document.getElementById("attest-subject").value.trim().toLowerCase();
  if (!isHex64(subject)) throw new Error("Subject must be a 64-character hex pubkey. Pick one from Discover, or paste one.");

  const type = document.getElementById("attest-type").value;
  const relStartDays = Number(document.getElementById("attest-rel-start").value) || 0;
  const lastActiveDays = Number(document.getElementById("attest-last-active").value) || 0;
  const verifiedRails = splitList(document.getElementById("attest-rails").value);
  const tierVal = document.getElementById("attest-tier").value;
  const slaVal = document.getElementById("attest-sla").value;
  const dispute = document.getElementById("attest-dispute").checked;
  const now = Math.floor(Date.now() / 1000);

  const input = {
    subject, type,
    relationshipStart: now - relStartDays * DAY,
    lastActive: now - lastActiveDays * DAY,
    verifiedRails,
    disputeMaliciousActor: dispute,
    createdAt: now,
  };
  if (tierVal) input.highestVolumeTier = tierVal;
  if (slaVal) input.slaCompliance = slaVal;

  let template;
  try { template = buildAttestation(input); }
  catch (err) { throw new Error(`Could not build that attestation: ${err.message}`); }

  const signed = finalizeEvent(template, mySk);
  const parsed = parseAttestation(signed);
  log(`Signed your attestation about ${short(subject)}. Parses: ${parsed.ok}.`, parsed.ok ? "ok" : "bad");
  if (!parsed.ok) throw new Error(`Signed event did not parse back as valid: ${parsed.errors.join("; ")}`);
  log("Publishing to relays…");
  const outcomes = await publishEvent(pool, relays, signed);
  for (const o of outcomes) log(`  ${o.ok ? "✓" : "✗"} ${o.relay}: ${o.ok ? "accepted" : o.reason}`, o.ok ? "ok" : "bad");
  return summarizePublish(outcomes);
}

const attestBtnEl = document.getElementById("attest-btn");
if (attestBtnEl) {
  const statusEl = document.getElementById("attest-status");
  attestBtnEl.addEventListener("click", withBusy(attestBtnEl, "Publishing…", doPublishAttestation, statusEl));
}

// ---------- evaluate trust ----------
function renderTrust(evidence, candidate) {
  const tr = document.getElementById("trust-result");
  if (!tr) return;
  tr.style.display = "block";
  requestAnimationFrame(() => tr.classList.add("visible"));

  const badges = document.getElementById("trust-badges");
  badges.innerHTML = "";
  const addBadge = (text, cls) => badges.appendChild(el("span", "badge" + (cls ? " " + cls : ""), text));
  addBadge(`distance: ${evidence.distance === null ? "unreachable" : evidence.distance}`, evidence.distance === 1 ? "good" : undefined);
  addBadge(`reliability: ${evidence.reliability}`, evidence.reliability === "direct" ? "good" : evidence.reliability === "unverified" ? "bad" : "warn");
  addBadge(`supporting: ${evidence.supportingAttestations.length}`);
  addBadge(`disputed by anchor: ${evidence.overriddenByAnchorDispute}`, evidence.overriddenByAnchorDispute ? "bad" : "good");
  addBadge(`conflicting: ${evidence.conflicting}`, evidence.conflicting ? "warn" : undefined);
  addBadge(`isolated cluster: ${evidence.isolatedCluster}`, evidence.isolatedCluster ? "warn" : undefined);

  document.getElementById("trust-json").textContent = JSON.stringify(evidence, null, 2);
  renderGraph(evidence, candidate);
}

function renderGraph(evidence, candidate) {
  const svg = document.getElementById("graph-svg");
  if (!svg) return;
  svg.innerHTML = "";
  const svgns = "http://www.w3.org/2000/svg";
  function make(tag, attrs) {
    const e = document.createElementNS(svgns, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }

  const candX = 610, candY = 90, anchorX = 90;
  const shown = anchors.slice(0, 5);
  const n = shown.length || 1;
  const spacing = n > 1 ? Math.min(34, 120 / (n - 1)) : 0;
  const startY = candY - (spacing * (n - 1)) / 2;

  const disputers = new Set(evidence.disputesFromAnchors.map((a) => a.attester));
  const supporters = new Set(evidence.supportingAttestations.map((a) => a.attester));

  shown.forEach((pk, i) => {
    const y = shown.length > 1 ? startY + i * spacing : candY;
    const isDisputer = disputers.has(pk);
    const isSupporter = supporters.has(pk) && !isDisputer;
    const stroke = isDisputer ? "#cf222e" : isSupporter ? "#1a7f37" : "#ccc";
    const line = make("line", { x1: anchorX, y1: y, x2: candX, y2: candY, stroke, "stroke-width": 2 });
    if (isDisputer) line.setAttribute("stroke-dasharray", "8 6");
    svg.appendChild(line);
    svg.appendChild(make("circle", { cx: anchorX, cy: y, r: 30, fill: "#111" }));
    const text = make("text", { x: anchorX, y: y + 4, "text-anchor": "middle", "font-weight": 600, "font-size": 10.5, fill: "#fff" });
    text.textContent = pk.slice(0, 8);
    svg.appendChild(text);
  });

  let candStroke = "#bbb", candWidth = 1.5;
  if (evidence.overriddenByAnchorDispute) { candStroke = "#cf222e"; candWidth = 2.5; }
  else if (evidence.reliability === "direct") { candStroke = "#1a7f37"; candWidth = 2.5; }
  svg.appendChild(make("circle", { cx: candX, cy: candY, r: 36, fill: "#fff", stroke: candStroke, "stroke-width": candWidth }));
  const candText = make("text", { x: candX, y: candY + 4, "text-anchor": "middle", "font-weight": 600, "font-size": 11.5, fill: "#111" });
  candText.textContent = candidate.slice(0, 8);
  svg.appendChild(candText);

  if (anchors.length > 5) {
    const more = make("text", { x: anchorX, y: candY + 64, "text-anchor": "middle", "font-size": 11, fill: "#888" });
    more.textContent = `+${anchors.length - 5} more anchor(s) not shown`;
    svg.appendChild(more);
  }
}

async function doEvaluateTrust() {
  if (!pool || !relays.length) throw new Error("No relays connected.");
  const candidate = document.getElementById("eval-candidate").value.trim().toLowerCase();
  if (!isHex64(candidate)) throw new Error("Candidate must be a 64-character hex pubkey.");
  if (!anchors.length) throw new Error("Add at least one anchor first, someone whose judgment you're willing to rely on.");

  const type = document.getElementById("eval-type").value;
  const rail = document.getElementById("eval-rail").value.trim();
  const minTier = document.getElementById("eval-min-tier").value;
  const query = { type };
  if (rail) query.rail = rail;
  if (minTier) query.minTier = minTier;

  log(`Fetching attestations about ${short(candidate)} from the relays…`);
  const result = await fetchAttestationsAbout(pool, relays, candidate);
  log(`Fetched ${result.attestations.length} attestation(s) (skipped ${result.skipped} irrelevant).`, "ok");
  const evidence = evaluateTrust(candidate, result.attestations, anchors.slice(), query);
  log(`evaluateTrust(): reliability = ${evidence.reliability}, overriddenByAnchorDispute = ${evidence.overriddenByAnchorDispute}`, "ok");
  renderTrust(evidence, candidate);
  return `reliability: ${evidence.reliability}${evidence.overriddenByAnchorDispute ? ", disputed by an anchor" : ""}.`;
}

const evaluateBtnEl = document.getElementById("evaluate-btn");
if (evaluateBtnEl) {
  const statusEl = document.getElementById("evaluate-status");
  evaluateBtnEl.addEventListener("click", withBusy(evaluateBtnEl, "Evaluating…", doEvaluateTrust, statusEl));
}

// ---------- init ----------
renderRelayList();
renderAnchors();
renderDiscovery();

// Prefill whichever of these two fields exists on this page from the last
// thing picked on Discover (index.html), if anything was picked.
const selectedSubject = loadJSON("selected_subject", null);
if (selectedSubject) {
  const attestSubjectEl = document.getElementById("attest-subject");
  if (attestSubjectEl && !attestSubjectEl.value) attestSubjectEl.value = selectedSubject;
  const evalCandidateEl = document.getElementById("eval-candidate");
  if (evalCandidateEl && !evalCandidateEl.value) evalCandidateEl.value = selectedSubject;
}

const storedSkHex = loadJSON("sk", null);
if (storedSkHex) {
  try { applyIdentity(hexToBytes(storedSkHex), { announce: false }); } catch { clearStored("sk"); }
} else {
  renderIdentityUI();
}

pool = createRelayPool();
log("Connecting to relays: " + relays.join(", "));
connectAllRelays();
