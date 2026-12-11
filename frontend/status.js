// Public status page: /s/<slug> (or status.html?slug=<slug>).

const slug = (location.pathname.match(/^\/s\/([^/]+)/) || [])[1]
  || new URLSearchParams(location.search).get("slug");

async function load() {
  if (!slug) return showError($("#load-error"), "No status page selected.");
  try {
    const data = await api(`/status/${encodeURIComponent(slug)}`);
    render(data);
    $("#page").classList.remove("hidden");
    $("#load-error").classList.add("hidden");
    $("#refreshed").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (err) {
    showError($("#load-error"), err.message);
  }
}

function render(data) {
  const m = data.monitor;
  document.title = `${m.name} status – CloudPulse`;
  $("#name").textContent = m.name;
  $("#url").textContent = m.url;
  $("#url").href = m.url;

  const pill = $("#pill");
  const labels = { up: "Operational", down: "Down", unknown: "Waiting for first check", paused: "Paused" };
  pill.className = `pill ${m.status}`;
  pill.textContent = labels[m.status] || m.status;
  $("#last-checked").textContent = `Last checked ${timeAgo(m.last_checked_at)}`;

  const latest = data.latest;
  const reason = $("#reason");
  if (latest && latest.error) {
    reason.textContent = `Latest check: ${latest.error}`;
    reason.classList.remove("hidden");
  } else {
    reason.classList.add("hidden");
  }

  $("#u24").textContent = fmtPct(data.uptime["24h"]);
  $("#u7").textContent = fmtPct(data.uptime["7d"]);
  $("#u30").textContent = fmtPct(data.uptime["30d"]);
  $("#avg").textContent = fmtMs(data.avg_response_ms_24h);
  $("#ssl").textContent = m.url.startsWith("https") ? sslText(latest && latest.ssl_days_left) : "No HTTPS";

  renderBars(data.daily);
  renderChart(data.response_times_24h);
  renderIncidents(data.incidents);

  const badgeUrl = `${API_BASE}/status/${m.slug}/badge.svg`;
  const absoluteBadge = new URL(badgeUrl, location.origin).href;
  $("#badge").src = badgeUrl;
  $("#badge-md").value = `[![uptime](${absoluteBadge})](${location.origin}/s/${m.slug})`;
}

function renderBars(days) {
  const bars = $("#bars");
  bars.innerHTML = "";
  for (const day of days) {
    const div = document.createElement("div");
    if (day.uptime == null) div.title = `${day.date}: no data`;
    else {
      div.className = day.uptime >= 99 ? "good" : day.uptime >= 95 ? "ok" : "bad";
      div.title = `${day.date}: ${day.uptime}% uptime (${day.checks} checks)`;
    }
    bars.appendChild(div);
  }
}

function renderChart(points) {
  const svg = $("#chart");
  const values = points.filter((p) => p.response_ms != null);
  $("#chart-empty").classList.toggle("hidden", values.length >= 2);
  svg.classList.toggle("hidden", values.length < 2);
  if (values.length < 2) return;

  const max = Math.max(...values.map((p) => p.response_ms)) * 1.1 || 1;
  const step = 600 / (values.length - 1);
  const coords = values.map((p, i) => `${(i * step).toFixed(1)},${(118 - (p.response_ms / max) * 110).toFixed(1)}`);
  svg.innerHTML = `<polyline points="${coords.join(" ")}" vector-effect="non-scaling-stroke"></polyline>
    <text x="4" y="12" font-size="11" fill="currentColor" opacity="0.6">${Math.round(max)} ms</text>`;
}

function renderIncidents(incidents) {
  const list = $("#incidents");
  if (!incidents.length) {
    list.innerHTML = `<li class="muted">No incidents recorded. 🎉</li>`;
    return;
  }
  list.innerHTML = incidents.map((i) => `
    <li>
      <strong>${i.ongoing ? "🔴 Ongoing outage" : "✅ Resolved"}</strong>
      <span class="muted small"> · ${escapeHtml(i.duration)}</span><br>
      <span class="small">${escapeHtml(i.cause)}</span><br>
      <span class="muted small">Started ${fmtDate(i.started_at)}${i.resolved_at ? ` · Resolved ${fmtDate(i.resolved_at)}` : ""}</span>
    </li>`).join("");
}

copyButton($("#copy-badge"), $("#badge-md"));
load();
setInterval(load, 60_000);
