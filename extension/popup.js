"use strict";

const DEFAULT_URL = "http://127.0.0.1:8787/";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

// Only explicit loopback http(s) URLs are accepted. No remote hosts, no file
// URLs, no javascript: URLs, and no automatic discovery or page inspection.
function validateLocalUrl(raw) {
  try {
    const url = new URL(String(raw || "").trim());
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return null;
    }
    if (!LOOPBACK_HOSTS.has(url.hostname)) {
      return null;
    }
    if (url.username || url.password) {
      return null;
    }
    return url.href;
  } catch (_error) {
    return null;
  }
}

async function loadSavedUrl() {
  const stored = await chrome.storage.local.get({ localUrl: DEFAULT_URL });
  const value = validateLocalUrl(stored.localUrl) || DEFAULT_URL;
  document.getElementById("url").value = value;
}

async function openReport() {
  const status = document.getElementById("status");
  const url = validateLocalUrl(document.getElementById("url").value);
  if (!url) {
    status.textContent = "Enter a loopback URL such as http://127.0.0.1:8787/.";
    return;
  }
  await chrome.storage.local.set({ localUrl: url });
  status.textContent = "Opening " + url;
  await chrome.tabs.create({ url });
}

document.addEventListener("DOMContentLoaded", () => {
  loadSavedUrl().catch(() => {
    document.getElementById("url").value = DEFAULT_URL;
  });
  document.getElementById("open").addEventListener("click", () => {
    openReport().catch((error) => {
      document.getElementById("status").textContent =
        "Could not open report: " + String(error && error.message ? error.message : error);
    });
  });
});
