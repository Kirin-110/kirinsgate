import { SITE_GROUPS, DEFAULT_SITES, clean } from "./sites.js";

const ru = !navigator.language.startsWith("en");
const T = ru ? {
  ok: "IP в порядке — сайты работают", pause: "Сайты на паузе", none: "Kirins;Gate не запущен",
  noneNote: "Без приложения Kirins;Gate вкладки не защищены. Запустите приложение на компьютере.",
  pauseNote: "Вернутся сами, как только VPN снова заработает.",
  sites: "Что ставить на паузу", extra: "Свои сайты блокируются на уровне сети; открытые вкладки лучше перезагрузить.",
  rtcAbout: "Браузер может показать сайтам ваш настоящий адрес через WebRTC, даже когда весь остальной трафик идёт через VPN или прокси.",
  check: "Проверить", fixOn: "Закрыть утечку", fixOff: "Вернуть как было", checking: "Проверяю…",
  rtcNone: "WebRTC не выдаёт сайтам ни одного адреса. Утечки нет.",
  rtcSame: "WebRTC показывает тот же адрес, что и VPN: ", rtcLeak: "Утечка: WebRTC показывает сайтам адрес ",
  rtcLeak2: " — он не совпадает с адресом VPN. Нажмите «Закрыть утечку».", rtcUnknown: "WebRTC видит адрес ", rtcUnknown2: ". Запустите Kirins;Gate, чтобы сравнить с IP.",
  fixed: "Готово: WebRTC больше не выдаёт адрес в обход прокси и VPN.",
  tzWarn: "Часовой пояс не совпадает со страной IP: ",
  groups: { ai: "ИИ", work: "Работа", freelance: "Фриланс", crypto: "Крипто", streaming: "Стриминг" },
} : {
  ok: "IP is fine — sites work", pause: "Sites are paused", none: "Kirins;Gate isn't running",
  noneNote: "Without the Kirins;Gate app tabs aren't protected. Start the app on your computer.",
  pauseNote: "They carry on automatically once the VPN is back.",
  sites: "What to pause", extra: "Extra sites are blocked at the network level; reload open tabs.",
  rtcAbout: "A browser can expose your real IP via WebRTC even when HTTP traffic goes through a VPN or proxy.",
  check: "Check", fixOn: "Close leak", fixOff: "Undo", checking: "Checking…",
  rtcNone: "WebRTC exposes no address. No leak.",
  rtcSame: "WebRTC matches the VPN address: ", rtcLeak: "Leak: WebRTC exposes ",
  rtcLeak2: " — different from your VPN IP. Click \"Close leak\".", rtcUnknown: "WebRTC sees ", rtcUnknown2: ". Start Kirins;Gate to compare.",
  fixed: "Done: WebRTC no longer leaks outside the proxy/VPN.",
  tzWarn: "Timezone does not match IP country: ",
  groups: { ai: "AI", work: "Work", freelance: "Freelance", crypto: "Crypto", streaming: "Streaming" },
};
const $ = (id) => document.getElementById(id);
let S = null;

async function renderState() {
  S = await chrome.runtime.sendMessage({ type: "state" });
  const tzWarn = !!(S.ok && S.timezone && S.timezone.mismatch);
  const cls = !S.ok ? "" : S.pause ? "warn" : tzWarn ? "warn" : "ok";
  $("state").className = "state " + cls;
  $("stateText").textContent = !S.ok ? T.none : S.pause ? T.pause : T.ok;
  $("ip").textContent = S.ok && S.ip ? `${S.country?.flag || ""} ${S.ip}` : "";
  let note = !S.ok ? T.noneNote : S.pause ? (S.reason ? S.reason + ". " : "") + T.pauseNote : "";
  if (tzWarn && !S.pause) {
    note = T.tzWarn + `${S.timezone.zone} (${S.timezone.zone_country}) vs ${S.timezone.ip_country}`;
  }
  $("stateNote").textContent = note;
  $("ver").textContent = S.ok ? `Kirins;Gate ${S.kirinsgate || ""} :${S.port || ""}` : "";
}

async function renderSites() {
  const { off = [], extra = [], groups = ["ai"] } = await chrome.storage.local.get(["off", "extra", "groups"]);
  $("sites").innerHTML = "";
  const grpBar = document.createElement("div");
  grpBar.style.cssText = "display:flex;gap:4px;flex-wrap:wrap;margin-bottom:8px";
  for (const g of Object.keys(SITE_GROUPS)) {
    const b = document.createElement("button");
    const active = groups.includes(g);
    b.textContent = T.groups[g] || g;
    b.style.cssText = `padding:2px 8px;border-radius:12px;font-size:11px;cursor:pointer;border:1px solid var(--line);background:${active ? "var(--accent)" : "transparent"};color:${active ? "#fff" : "inherit"}`;
    b.addEventListener("click", async () => {
      const next = active ? groups.filter((x) => x !== g) : [...groups, g];
      await chrome.storage.local.set({ groups: next });
      await chrome.runtime.sendMessage({ type: "sites-changed" });
      renderSites();
    });
    grpBar.appendChild(b);
  }
  $("sites").appendChild(grpBar);

  const visible = [...new Set([...groups.flatMap((g) => SITE_GROUPS[g] || []), ...extra])];
  for (const d of visible) {
    const l = document.createElement("label");
    l.className = "site";
    l.innerHTML = `<input type="checkbox" ${off.includes(d) ? "" : "checked"}><span></span>`;
    l.querySelector("span").textContent = d;
    l.querySelector("input").addEventListener("change", async (e) => {
      const cur = (await chrome.storage.local.get("off")).off || [];
      const next = e.target.checked ? cur.filter((x) => x !== d) : [...new Set([...cur, d])];
      await chrome.storage.local.set({ off: next });
      await chrome.runtime.sendMessage({ type: "sites-changed" });
    });
    $("sites").appendChild(l);
  }
  $("extraNote").textContent = extra.length ? T.extra : "";
}

$("addSite").addEventListener("click", async () => {
  const d = clean($("newSite").value);
  if (!d) return;
  const { extra = [] } = await chrome.storage.local.get("extra");
  if (!extra.includes(d) && !DEFAULT_SITES.includes(d)) await chrome.storage.local.set({ extra: [...extra, d] });
  $("newSite").value = "";
  await chrome.runtime.sendMessage({ type: "sites-changed" });
  renderSites();
});

// Uses self-hosted STUN servers returned by the Kirins;Gate daemon (falls back to Google STUN).
async function webrtcAddresses() {
  const stuns = (S && Array.isArray(S.stun_servers) && S.stun_servers.length)
    ? S.stun_servers
    : ["stun:stun.l.google.com:19302"];
  const pc = new RTCPeerConnection({ iceServers: stuns.map((u) => ({ urls: u })) });
  const found = new Set();
  pc.createDataChannel("kg");
  pc.onicecandidate = (e) => {
    const c = e.candidate && e.candidate.candidate;
    const m = c && / typ srflx/.test(c) && c.match(/ (\d+\.\d+\.\d+\.\d+|[0-9a-f:]+:[0-9a-f:]+) \d+ typ/i);
    if (m) found.add(m[1]);
  };
  await pc.setLocalDescription(await pc.createOffer());
  await new Promise((r) => setTimeout(r, 2500));
  pc.close();
  return [...found];
}

$("rtcCheck").addEventListener("click", async () => {
  $("rtcResult").textContent = T.checking;
  await renderState();
  const ips = await webrtcAddresses().catch(() => []);
  if (!ips.length) {
    await chrome.storage.local.set({ webrtcLeak: false });
    await chrome.runtime.sendMessage({ type: "sites-changed" });
    return ($("rtcResult").textContent = T.rtcNone);
  }
  if (!S.ok) return ($("rtcResult").textContent = T.rtcUnknown + ips.join(", ") + T.rtcUnknown2);
  const leak = ips.find((ip) => ip !== S.ip && ip !== S.ip6);
  await chrome.storage.local.set({ webrtcLeak: !!leak });
  await chrome.runtime.sendMessage({ type: "sites-changed" });
  $("rtcResult").textContent = leak ? T.rtcLeak + leak + T.rtcLeak2 : T.rtcSame + ips.join(", ");
  $("rtcResult").style.color = leak ? "var(--bad)" : "";
});

const policy = chrome.privacy.network.webRTCIPHandlingPolicy;
async function renderFix() {
  const { value } = await policy.get({});
  const on = value === "disable_non_proxied_udp";
  $("rtcFix").textContent = on ? T.fixOff : T.fixOn;
  $("rtcFix").className = on ? "" : "pri";
  return on;
}
$("rtcFix").addEventListener("click", async () => {
  if (await renderFix()) await policy.clear({});
  else {
    await policy.set({ value: "disable_non_proxied_udp" });
    $("rtcResult").textContent = T.fixed;
    $("rtcResult").style.color = "";
  }
  renderFix();
});

$("hSites").textContent = T.sites;
$("rtcAbout").textContent = T.rtcAbout;
$("rtcCheck").textContent = T.check;
$("studio").addEventListener("click", (e) => {
  e.preventDefault();
  chrome.tabs.create({ url: "https://github.com/Kirin-110/kirinsgate" });
});
renderState();
renderSites();
renderFix();
setInterval(renderState, 1500);
