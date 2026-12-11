// Home page: instant check + "keep watching".

let lastCheckedUrl = null;

$("#check-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const url = $("#url").value.trim();
  const button = $("#check-btn");
  $("#check-error").classList.add("hidden");
  if (!url) return showError($("#check-error"), "Please enter a website address.");

  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const result = await api("/check", { method: "POST", body: { url } });
    renderResult(result);
  } catch (err) {
    $("#result").classList.add("hidden");
    showError($("#check-error"), err.message);
  } finally {
    button.disabled = false;
    button.textContent = "Check";
  }
});

function renderResult(r) {
  lastCheckedUrl = r.url;
  const pill = $("#result-pill");
  pill.className = "pill " + (r.is_up ? "up" : "down");
  pill.textContent = r.is_up ? "Up" : "Down";
  $("#result-url").textContent = r.final_url || r.url;

  const reason = $("#result-reason");
  if (r.error) {
    reason.textContent = r.error;
    reason.classList.remove("hidden");
  } else {
    reason.classList.add("hidden");
  }

  $("#r-time").textContent = fmtMs(r.response_ms);
  $("#r-code").textContent = r.status_code ?? "–";
  $("#r-ssl").textContent = r.url.startsWith("https") || (r.final_url || "").startsWith("https") ? sslText(r.ssl_days_left) : "No HTTPS";
  $("#r-dns").textContent = fmtMs(r.dns_ms);
  const redirects = r.redirects ? ` · followed ${r.redirects} redirect${r.redirects > 1 ? "s" : ""}` : "";
  $("#r-meta").textContent = `Checked from ${r.region} at ${new Date(r.checked_at).toLocaleTimeString()}${redirects}`;

  $("#watch-box").classList.remove("hidden");
  $("#watching").classList.add("hidden");
  $("#watch-error").classList.add("hidden");
  $("#result").classList.remove("hidden");
}

$("#watch-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!lastCheckedUrl) return;
  const button = $("#watch-btn");
  $("#watch-error").classList.add("hidden");
  button.disabled = true;
  button.textContent = "Setting up…";
  try {
    const monitor = await api("/monitors", {
      method: "POST",
      body: { url: lastCheckedUrl, name: $("#watch-name").value.trim() || undefined },
    });
    // Links are built from the current address so they work locally and in the cloud.
    const statusUrl = `${location.origin}/s/${monitor.slug}`;
    const manageUrl = `${location.origin}/manage.html?id=${monitor.id}&token=${encodeURIComponent(new URL(monitor.manage_url).searchParams.get("token"))}`;
    $("#status-link").value = statusUrl;
    $("#manage-link").value = manageUrl;
    $("#open-status").href = statusUrl;
    $("#open-manage").href = manageUrl;
    saveToBrowser(monitor, manageUrl);
    $("#watch-box").classList.add("hidden");
    $("#watching").classList.remove("hidden");
  } catch (err) {
    showError($("#watch-error"), err.message);
  } finally {
    button.disabled = false;
    button.textContent = "Keep watching";
  }
});

// Remember manage links in this browser as a convenience (the user should still save the link).
function saveToBrowser(monitor, manageUrl) {
  try {
    const saved = JSON.parse(localStorage.getItem("cloudpulse:monitors") || "[]");
    saved.unshift({ name: monitor.name, slug: monitor.slug, manage: manageUrl });
    localStorage.setItem("cloudpulse:monitors", JSON.stringify(saved.slice(0, 20)));
  } catch (_) { /* storage may be unavailable */ }
}

copyButton($("#copy-status"), $("#status-link"));
copyButton($("#copy-manage"), $("#manage-link"));
