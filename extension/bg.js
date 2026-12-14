// Asks the local Kirins;Gate app whether the VPN/IP is right (scanning fallback ports
// 47833, 41833, 35833, 29833 so WSL2 port reservations never break the link), and pauses
// selected sites when it isn't. Also highlights WebRTC or timezone warnings on the badge.
import { enabledSites } from "./sites.js";

const PORTS = [47833, 41833, 35833, 29833];
const RULE_IDS = [1, 2, 3];
let lastPort = PORTS[0];
let cache = { at: 0, state: null };
let applied = null;
let inflight = null;

async function fetchState() {
  const order = [lastPort, ...PORTS.filter((p) => p !== lastPort)];
  for (const port of order) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/ext/v1/state`, { cache: "no-store" });
      if (!r.ok) continue;
      lastPort = port;
      return { ok: true, port, ...(await r.json()) };
    } catch {
      // try next fallback port
    }
  }
  return { ok: false, pause: false };
}

export async function state() {
  if (Date.now() - cache.at < 700 && cache.state) return cache.state;
  if (!inflight) {
    inflight = (async () => {
      try {
        const s = await fetchState();
        cache = { at: Date.now(), state: s };
        await apply(s).catch((e) => console.warn("Kirins;Gate: rules", e.message));
        return s;
      } finally {
        inflight = null;
      }
    })();
  }
  return inflight;
}

async function apply(s) {
  const pause = !!(s.ok && s.pause);
  const sites = await enabledSites();
  const key = pause + "|" + sites.join(",");
  if (key !== applied) {
    const addRules = [];
    if (pause && sites.length) {
      const blocked = chrome.runtime.getURL("blocked.html");
      addRules.push(
        {
          id: 1, priority: 3,
          action: { type: "redirect", redirect: { regexSubstitution: blocked + "#\\0" } },
          condition: { regexFilter: "^https?://.*", requestDomains: sites, resourceTypes: ["main_frame"] },
        },
        { id: 2, priority: 2, action: { type: "block" }, condition: { requestDomains: sites, excludedResourceTypes: ["main_frame"] } },
        { id: 3, priority: 1, action: { type: "block" }, condition: { initiatorDomains: sites, excludedResourceTypes: ["main_frame"] } },
      );
    }
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: RULE_IDS, addRules });
    applied = key;
  }
  const { webrtcLeak = false } = await chrome.storage.local.get("webrtcLeak");
  const tzWarn = !!(s.ok && s.timezone && s.timezone.mismatch);
  const warn = !pause && s.ok && (webrtcLeak || tzWarn);

  const badge = !s.ok ? ["!", "#8B93A1"] : s.pause ? ["II", "#F5A524"] : warn ? ["!", "#F59E0B"] : ["", "#22C55E"];
  await chrome.action.setBadgeText({ text: badge[0] });
  await chrome.action.setBadgeBackgroundColor({ color: badge[1] });
  await chrome.action.setIcon({ path: s.ok ? { 16: "icons/icon16.png", 32: "icons/icon32.png" } : { 16: "icons/off16.png", 32: "icons/off32.png" } });
}

chrome.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg?.type === "state") {
    state().then(reply);
    return true;
  }
  if (msg?.type === "sites-changed") {
    applied = null;
    cache.at = 0;
    state().then(reply);
    return true;
  }
});

chrome.alarms.create("poll", { periodInMinutes: 0.5 });
chrome.alarms.onAlarm.addListener(() => state());
chrome.runtime.onStartup.addListener(() => state());
chrome.runtime.onInstalled.addListener(() => state());
