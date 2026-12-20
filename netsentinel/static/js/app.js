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
  const exportMdLink = document.getElementById("export-md-link");
  const exportSarifLink = document.getElementById("export-sarif-link");
  const historyBody = document.getElementById("history-body");

  let activeMode = "ports";

  tabButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeMode = btn.dataset.mode;
      tabButtons.forEach((b) => {
        const isSelected = b === btn;
        b.classList.toggle("active", isSelected);
        b.setAttribute("aria-selected", isSelected ? "true" : "false");
      });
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
    const rawText = await res.text();
    let data = {};
    try {
      data = rawText ? JSON.parse(rawText) : {};
    } catch (_) {
      data = { detail: rawText || `HTTP ${res.status}` };
    }
    if (!res.ok) {
      const detail = Array.isArray(data.detail)
        ? data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ")
        : data.detail;
      throw new Error(detail || `Diagnostic request failed (${res.status})`);
    }
    return data;
  }

  const GRADE_CLASSES = [
    "grade-stable",
    "grade-degraded",
    "grade-unstable",
    "grade-offline",
  ];

  function updateResultView(mode, target, data) {
    kpiTarget.textContent = target || "-";
    kpiMode.textContent = mode.toUpperCase();
    kpiScore.classList.remove(...GRADE_CLASSES);
    const stability =
      mode === "latency" && data.result && data.result.stability
        ? data.result.stability
        : null;
    if (stability && stability.grade) {
      const avgText =
        data.result.avg_ms !== null && data.result.avg_ms !== undefined
          ? ` • ${data.result.avg_ms} ms`
          : "";
      kpiScore.textContent = `${stability.grade} (${stability.score}/100)${avgText}`;
      const gradeClass = `grade-${String(stability.grade).toLowerCase()}`;
      if (GRADE_CLASSES.includes(gradeClass)) {
        kpiScore.classList.add(gradeClass);
      }
    } else {
      kpiScore.textContent =
        data.score !== undefined && data.score !== null ? `${data.score}` : "OK";
    }
    kpiScanId.textContent = data.scan_id ? `#${data.scan_id}` : "-";

    if (data.scan_id) {
      exportBar.classList.remove("hidden");
      exportHtmlLink.href = `/api/scans/${data.scan_id}/export?format=html`;
      exportJsonLink.href = `/api/scans/${data.scan_id}/export?format=json`;
      if (exportMdLink) exportMdLink.href = `/api/scans/${data.scan_id}/export?format=md`;
      if (exportSarifLink) exportSarifLink.href = `/api/scans/${data.scan_id}/export?format=sarif`;
    } else {
      exportBar.classList.add("hidden");
    }
    outputEl.textContent = JSON.stringify(data.result || data, null, 2);
  }

  function showErrorView(mode, target, err) {
    kpiTarget.textContent = target || "-";
    kpiMode.textContent = mode.toUpperCase();
    kpiScore.classList.remove(...GRADE_CLASSES);
    kpiScore.classList.add("grade-offline");
    kpiScore.textContent = "ERROR";
    kpiScanId.textContent = "-";
    exportBar.classList.add("hidden");
    exportHtmlLink.href = "#";
    exportJsonLink.href = "#";
    if (exportMdLink) exportMdLink.href = "#";
    if (exportSarifLink) exportSarifLink.href = "#";
    outputEl.textContent = `Error: ${err.message}`;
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
        const scanId = Number(item.id);

        const tdId = document.createElement("td");
        tdId.className = "mono";
        tdId.textContent = `#${scanId}`;

        const tdType = document.createElement("td");
        tdType.className = "mono";
        tdType.textContent = String(item.scan_type || "");

        const tdTarget = document.createElement("td");
        tdTarget.className = "mono";
        tdTarget.textContent = String(item.target || "");

        const tdScore = document.createElement("td");
        tdScore.className = "mono";
        tdScore.textContent =
          item.score !== null && item.score !== undefined ? String(item.score) : "-";

        const tdActions = document.createElement("td");
        tdActions.className = "actions-row";

        const htmlLink = document.createElement("a");
        htmlLink.className = "btn-secondary";
        htmlLink.href = `/api/scans/${encodeURIComponent(scanId)}/export?format=html`;
        htmlLink.target = "_blank";
        htmlLink.rel = "noopener noreferrer";
        htmlLink.textContent = "HTML";

        const jsonLink = document.createElement("a");
        jsonLink.className = "btn-secondary";
        jsonLink.href = `/api/scans/${encodeURIComponent(scanId)}/export?format=json`;
        jsonLink.target = "_blank";
        jsonLink.rel = "noopener noreferrer";
        jsonLink.textContent = "JSON";

        tdActions.appendChild(htmlLink);
        tdActions.appendChild(jsonLink);

        tr.appendChild(tdId);
        tr.appendChild(tdType);
        tr.appendChild(tdTarget);
        tr.appendChild(tdScore);
        tr.appendChild(tdActions);
        historyBody.appendChild(tr);
      }
    } catch (err) {
      historyBody.innerHTML = "";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.textContent = `Failed to load history: ${err.message}`;
      tr.appendChild(td);
      historyBody.appendChild(tr);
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
      const safeTarget = (data.result && data.result.target) || host;
      updateResultView("ports", safeTarget, data);
      await loadHistory();
    } catch (err) {
      showErrorView("ports", "-", err);
    }
  });

  document.getElementById("form-latency").addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = document.getElementById("lat-host").value.trim();
    const port = parseInt(document.getElementById("lat-port").value || "443", 10);
    const count = parseInt(document.getElementById("lat-count").value || "5", 10);
    try {
      const data = await postJson("/api/scan/latency", { host, port, count });
      const safeHost = (data.result && data.result.target) || host;
      updateResultView("latency", `${safeHost}:${port}`, data);
      await loadHistory();
    } catch (err) {
      showErrorView("latency", "-", err);
    }
  });

  document.getElementById("form-dns").addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = document.getElementById("dns-domain").value.trim();
    const dkimEl = document.getElementById("dns-dkim");
    const dkimRaw = dkimEl ? dkimEl.value.trim() : "";
    const payload = { domain };
    if (dkimRaw) {
      payload.dkim_selectors = dkimRaw.split(",").map((s) => s.trim()).filter(Boolean);
    }
    try {
      const data = await postJson("/api/audit/dns", payload);
      const safeDomain = (data.result && data.result.domain) || domain;
      updateResultView("dns", safeDomain, data);
      await loadHistory();
    } catch (err) {
      showErrorView("dns", "-", err);
    }
  });

  document.getElementById("form-tls").addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = document.getElementById("tls-host").value.trim();
    const port = parseInt(document.getElementById("tls-port").value || "443", 10);
    try {
      const data = await postJson("/api/audit/tls", { host, port });
      const safeHost = (data.result && data.result.target) || host;
      updateResultView("tls", `${safeHost}:${port}`, data);
      await loadHistory();
    } catch (err) {
      showErrorView("tls", "-", err);
    }
  });

  document.getElementById("form-http").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = document.getElementById("http-url").value.trim();
    try {
      const data = await postJson("/api/audit/http", { url });
      const safeUrl = (data.result && data.result.target_url) || url;
      updateResultView("http", safeUrl, data);
      await loadHistory();
    } catch (err) {
      showErrorView("http", "-", err);
    }
  });

  document.getElementById("form-full").addEventListener("submit", async (e) => {
    e.preventDefault();
    const host = document.getElementById("full-host").value.trim();
    const ports = document.getElementById("full-ports").value.trim();
    const latencyPortRaw = document.getElementById("full-latency-port").value.trim();
    const latencyPort = latencyPortRaw ? parseInt(latencyPortRaw, 10) : 80;
    const domain = document.getElementById("full-domain").value.trim();
    const tlsPortRaw = document.getElementById("full-tls-port").value.trim();
    const httpUrl = document.getElementById("full-http-url").value.trim();
    const timeoutRaw = document.getElementById("full-timeout").value.trim();
    const timeout = timeoutRaw ? parseFloat(timeoutRaw) : 2.0;

    const payload = {
      host,
      ports,
      latency_port: latencyPort,
      timeout,
    };
    if (domain) {
      payload.domain = domain;
    }
    if (tlsPortRaw) {
      payload.tls_port = parseInt(tlsPortRaw, 10);
    }
    if (httpUrl) {
      payload.http_url = httpUrl;
    }

    try {
      const data = await postJson("/api/scan/full", payload);
      const safeTarget = (data.result && data.result.target) || host;
      updateResultView("full", safeTarget, data);
      await loadHistory();
    } catch (err) {
      showErrorView("full", "-", err);
    }
  });

  document.getElementById("refresh-history-btn").addEventListener("click", loadHistory);
  loadHistory();
})();
