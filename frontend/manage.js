// Manage page: manage.html?id=<monitor id>&token=<secret manage token>

const params = new URLSearchParams(location.search);
const monitorId = params.get("id");
const token = params.get("token");
let monitor = null;

const placeholders = {
  email: "you@example.com",
  discord: "https://discord.com/api/webhooks/…",
  slack: "https://hooks.slack.com/services/…",
};

async function load() {
  if (!monitorId || !token) return showError($("#load-error"), "This manage link is incomplete. Use the full link you saved.");
  try {
    monitor = await api(`/monitors/${encodeURIComponent(monitorId)}`, { token });
    render();
    $("#page").classList.remove("hidden");
  } catch (err) {
    showError($("#load-error"), err.message);
  }
}

function render() {
  $("#title").textContent = `Manage ${monitor.name}`;
  $("#status-link").href = `/s/${monitor.slug}`;
  $("#name").value = monitor.name;
  $("#interval").value = String(monitor.interval_seconds);
  $("#toggle-active").textContent = monitor.is_active ? "Pause checks" : "Resume checks";

  const list = $("#alerts");
  if (!monitor.alerts.length) {
    list.innerHTML = `<li class="muted small">No alerts yet.</li>`;
  } else {
    list.innerHTML = monitor.alerts.map((a) => `
      <li class="row" style="justify-content: space-between">
        <span><strong>${escapeHtml(a.kind)}</strong> · ${escapeHtml(a.target)}
          ${a.verified ? "" : `<span class="muted small">(waiting for email confirmation)</span>`}</span>
        <button type="button" class="secondary" data-remove="${escapeHtml(a.id)}">Remove</button>
      </li>`).join("");
  }
}

async function patch(body, message) {
  try {
    monitor = await api(`/monitors/${encodeURIComponent(monitorId)}`, { method: "PATCH", body, token });
    render();
    $("#settings-msg").textContent = message;
    $("#settings-msg").classList.remove("hidden");
  } catch (err) {
    $("#settings-msg").textContent = err.message;
    $("#settings-msg").classList.remove("hidden");
  }
}

$("#settings-form").addEventListener("submit", (event) => {
  event.preventDefault();
  patch({ name: $("#name").value.trim(), interval_seconds: Number($("#interval").value) }, "Saved.");
});

$("#toggle-active").addEventListener("click", () => {
  patch({ is_active: !monitor.is_active }, monitor.is_active ? "Checks paused." : "Checks resumed.");
});

$("#alert-kind").addEventListener("change", () => {
  $("#alert-target").placeholder = placeholders[$("#alert-kind").value];
});

$("#alert-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const kind = $("#alert-kind").value;
  const target = $("#alert-target").value.trim();
  $("#alert-error").classList.add("hidden");
  $("#alert-msg").classList.add("hidden");
  if (!target) return showError($("#alert-error"), "Please fill in where to send alerts.");

  const button = $("#alert-btn");
  button.disabled = true;
  try {
    await api(`/monitors/${encodeURIComponent(monitorId)}/alerts`, { method: "POST", body: { kind, target }, token });
    $("#alert-target").value = "";
    $("#alert-msg").textContent = kind === "email"
      ? "Check your inbox and click the confirmation link to start receiving alerts."
      : "Connected! We sent a test message to your channel.";
    $("#alert-msg").classList.remove("hidden");
    await load();
  } catch (err) {
    showError($("#alert-error"), err.message);
  } finally {
    button.disabled = false;
  }
});

$("#alerts").addEventListener("click", async (event) => {
  const id = event.target.getAttribute("data-remove");
  if (!id) return;
  try {
    await api(`/monitors/${encodeURIComponent(monitorId)}/alerts/${encodeURIComponent(id)}`, { method: "DELETE", token });
    await load();
  } catch (err) {
    showError($("#alert-error"), err.message);
  }
});

$("#delete-btn").addEventListener("click", async () => {
  if (!window.confirm(`Delete "${monitor.name}" and all its history? This can't be undone.`)) return;
  try {
    await api(`/monitors/${encodeURIComponent(monitorId)}`, { method: "DELETE", token });
    document.querySelector("main").innerHTML = `<h1>Monitor deleted</h1><p class="lead">All checks have stopped. <a href="/">Back to CloudPulse</a></p>`;
  } catch (err) {
    showError($("#load-error"), err.message);
  }
});

load();
