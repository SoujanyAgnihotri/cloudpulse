// Shared helpers used by every page.

const API_BASE = (window.CLOUDPULSE_API_BASE || "").replace(/\/$/, "") + "/api";

async function api(path, { method = "GET", body, token } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers["X-Manage-Token"] = token;

  let response;
  try {
    response = await fetch(API_BASE + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (err) {
    throw new Error("Can't reach the CloudPulse API. Is the backend running?");
  }
  if (response.status === 204) return null;
  let data = null;
  try { data = await response.json(); } catch (_) { /* empty body */ }
  if (!response.ok) throw new Error((data && data.error) || `Request failed (${response.status})`);
  return data;
}

function $(selector) { return document.querySelector(selector); }

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function fmtMs(ms) { return ms == null ? "–" : `${Math.round(ms)} ms`; }
function fmtPct(p) { return p == null ? "–" : `${p}%`; }

function timeAgo(iso) {
  if (!iso) return "never";
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return `${Math.round(seconds)}s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
}

function fmtDate(iso) { return iso ? new Date(iso).toLocaleString() : "–"; }

function showError(el, message) {
  el.textContent = message;
  el.classList.remove("hidden");
}

function copyButton(button, input) {
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(input.value);
      button.textContent = "Copied";
      setTimeout(() => (button.textContent = "Copy"), 1500);
    } catch (_) {
      input.select();
    }
  });
}

function sslText(days) {
  if (days == null) return "–";
  if (days < 0) return "Expired";
  return `${days} days left`;
}
