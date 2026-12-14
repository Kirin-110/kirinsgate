// Categorized sites the extension can pause when Kirins;Gate says the IP isn't allowed.
// AI sites are enabled by default; other groups can be toggled in the popup or added as extra domains.
export const SITE_GROUPS = {
  ai: [
    "claude.ai",
    "claude.com",
    "chatgpt.com",
    "chat.openai.com",
    "platform.openai.com",
    "sora.com",
    "gemini.google.com",
    "aistudio.google.com",
    "notebooklm.google.com",
    "perplexity.ai",
    "copilot.microsoft.com",
    "grok.com",
    "chat.deepseek.com",
    "chat.mistral.ai",
    "poe.com",
    "console.anthropic.com",
    "cursor.com",
    "v0.dev",
    "lovable.dev",
    "bolt.new",
  ],
  work: ["figma.com", "notion.so", "notion.com", "miro.com", "canva.com"],
  freelance: ["upwork.com", "fiverr.com", "freelancer.com", "contra.com"],
  crypto: ["binance.com", "bybit.com", "okx.com", "coinbase.com", "kraken.com", "kucoin.com"],
  streaming: ["netflix.com", "spotify.com", "disneyplus.com", "max.com"],
};

export const DEFAULT_SITES = SITE_GROUPS.ai;

export function clean(s) {
  s = String(s || "").trim().toLowerCase();
  try {
    if (s.includes("/")) s = new URL(s.includes("://") ? s : "https://" + s).hostname;
  } catch {
    return "";
  }
  s = s.replace(/^www\./, "");
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(s) ? s : "";
}

export async function enabledSites() {
  const { off = [], extra = [], groups = ["ai"] } = await chrome.storage.local.get(["off", "extra", "groups"]);
  const fromGroups = groups.flatMap((g) => SITE_GROUPS[g] || []);
  return [...new Set([...fromGroups, ...extra])].filter((d) => !off.includes(d));
}
