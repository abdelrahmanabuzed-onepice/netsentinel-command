(() => {
  const tabButtons = document.querySelectorAll(".tab-btn");
  const modeForms = document.querySelectorAll(".mode-form");
  const outputEl = document.getElementById("diagnostic-output");
  const kpiTarget = document.getElementById("kpi-target");
  const kpiMode = document.getElementById("kpi-mode");
  const kpiScore = document.getElementById("kpi-score");
  const kpiScanId = document.getElementById("kpi-scan-id");
  const exportBar = document.getElementById("export-bar");
  const exportHtmlLink = document.getElementById("export-html-link");
  const exportJsonLink = document.getElementById("export-json-link");
  const historyBody = document.getElementById("history-body");

  let activeMode = "ports";

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeMode = btn.dataset.mode;
      tabButtons.forEach((b) => b.classList.toggle("active", b === btn));
      modeForms.forEach((f) =>
        f.classList.toggle("hidden", f.dataset.mode !== activeMode)
      );
    });
  });

  async function postJson(url, payload) {
    outputEl.textContent = "Executing diagnostic probe...";
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "Diagnostic request failed");
    }
    return data;
  }

  function updateResultView(mode, target, data) {
    kpiTarget.textContent = target || "-";
    kpiMode.textContent = mode.toUpperCase();
    kpiScore.textContent =
      data.score !== undefined && data.score !== null ? `${data.score}` : "OK";
    kpiScanId.textContent = data.scan_id ? `#${data.scan_id}` : "-";

    if (data.scan_id) {
      exportBar.classList.remove("hidden");
      exportHtmlLink.href = `/api/scans/${data.scan_id}/export?format=html`;
      exportJsonLink.href = `/api/scans/${data.scan_id}/export?format=json`;
    }
    outputEl.textContent = JSON.stringify(data.result || data, null, 2);
  }

  async function loadHistory() {
    try {
      const res = await fetch("/api/scans?limit=15");
      const data = await res.json();
      const scans = data.scans || [];
      historyBody.innerHTML = "";
      if (scans.length === 0) {
        historyBody.innerHTML =
          '<tr><td colspan="5" class="mono">No scans recorded yet.</td></tr>';
        return;
      }
      for (const item of scans) {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="mono">#${item.id}</td>
          <td class="mono">${item.scan_type}</td>
          <td class="mono">${item.target}</td>
          <td class="mono">${item.score !== null && item.score !== undefined ? item.score : "-"}</td>
          <td class="actions-row">
            <a class="btn-secondary" href="/api/scans/${item.id}/export?format=html" target="_blank">HTML</a>
            <a class="btn-secondary" href="/api/scans/${item.id}/export?format=json" target="_blank">JSON</a>
          </td>
        `;
        historyBody.appendChild(tr);
      }
    } catch (err) {
      historyBody.innerHTML = `<tr><td colspan="5">Failed to load history: ${err.message}</td></tr>`;
    }
  }

  document.getElementById("form-ports").addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = document.getElementById("ports-host").value.trim();
    const portsSpec = document.getElementById("ports-spec").value.trim();
    const timeout = parseFloat(document.getElementById("ports-timeout").value || "1.5");
    try {
      const data = await postJson("/api/scan/ports", {
        host,
        ports: portsSpec,
        timeout,
      });
      updateResultView("ports", host, data);
      await loadHistory();
    } catch (err) {
      outputEl.textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById("form-latency").addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = document.getElementById("lat-host").value.trim();
    const port = parseInt(document.getElementById("lat-port").value || "443", 10);
    const count = parseInt(document.getElementById("lat-count").value || "5", 10);
    try {
      const data = await postJson("/api/scan/latency", { host, port, count });
      updateResultView("latency", `${host}:${port}`, data);
      await loadHistory();
    } catch (err) {
      outputEl.textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById("form-dns").addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = document.getElementById("dns-domain").value.trim();
    try {
      const data = await postJson("/api/audit/dns", { domain });
      updateResultView("dns", domain, data);
      await loadHistory();
    } catch (err) {
      outputEl.textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById("form-tls").addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = document.getElementById("tls-host").value.trim();
    const port = parseInt(document.getElementById("tls-port").value || "443", 10);
    try {
      const data = await postJson("/api/audit/tls", { host, port });
      updateResultView("tls", `${host}:${port}`, data);
      await loadHistory();
    } catch (err) {
      outputEl.textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById("form-http").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = document.getElementById("http-url").value.trim();
    try {
      const data = await postJson("/api/audit/http", { url });
      updateResultView("http", url, data);
      await loadHistory();
    } catch (err) {
      outputEl.textContent = `Error: ${err.message}`;
    }
  });

  document.getElementById("refresh-history-btn").addEventListener("click", loadHistory);
  loadHistory();
})();
