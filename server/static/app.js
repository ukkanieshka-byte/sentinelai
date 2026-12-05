/* SentinelAI Unified Control Plane Dashboard (XSS-safe DOM rendering) */

(function () {
  "use strict";

  const state = {
    selectedTarget: null,
    selectedIncidentKey: null,
    chart: null,
    dashboard: null,
  };

  function el(tag, className, textContent) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (textContent !== undefined && textContent !== null) {
      node.textContent = String(textContent);
    }
    return node;
  }

  function getOperatorToken() {
    const input = document.getElementById("operator-token-input");
    return input ? input.value.trim() : "";
  }

  function showFormFeedback(message, isError) {
    const feedback = document.getElementById("target-form-feedback");
    if (!feedback) return;
    feedback.textContent = message;
    feedback.className = isError
      ? "text-xs font-mono mt-2 text-rose-400"
      : "text-xs font-mono mt-2 text-emerald-400";
  }

  function statusBadgeClasses(status) {
    if (status === "healthy" || status === "resolved") {
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    }
    if (status === "critical" || status === "open" || status === "rejected") {
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    }
    if (status === "degraded" || status === "awaiting_approval" || status === "verifying") {
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    }
    return "bg-slate-800 text-slate-300 border-slate-700";
  }

  async function loadEvidence(type, id) {
    const inspector = document.getElementById("evidence-inspector");
    const title = document.getElementById("evidence-inspector-title");
    const body = document.getElementById("evidence-inspector-body");
    if (!inspector || !title || !body) return;

    const endpoint =
      type === "metric"
        ? `/api/evidence/metric/${encodeURIComponent(id)}`
        : `/api/evidence/log/${encodeURIComponent(id)}`;

    inspector.classList.remove("hidden");
    title.textContent = `Loading ${id}...`;
    body.textContent = "";

    try {
      const resp = await fetch(endpoint);
      const data = await resp.json();
      if (!resp.ok) {
        title.textContent = `Evidence Error (${id})`;
        body.textContent = data.detail || "Unable to fetch evidence.";
        return;
      }
      title.textContent = `Evidence ${data.id} (${data.target_name})`;
      body.textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      title.textContent = `Evidence Error (${id})`;
      body.textContent = err instanceof Error ? err.message : "Network error.";
    }
  }

  async function decideIncident(incidentKey, actionType, selectedAction) {
    const token = getOperatorToken();
    if (!token) {
      const tokenInput = document.getElementById("operator-token-input");
      if (tokenInput) tokenInput.focus();
      showFormFeedback("Enter X-Operator-Token in the header before approving or rejecting.", true);
      return;
    }

    try {
      const resp = await fetch(
        `/api/incidents/${encodeURIComponent(incidentKey)}/${actionType}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Operator-Token": token,
          },
          body: JSON.stringify(selectedAction ? { action: selectedAction } : {}),
        }
      );
      const data = await resp.json();
      if (!resp.ok) {
        showFormFeedback(data.detail || `Failed to ${actionType} incident.`, true);
        return;
      }
      showFormFeedback(`Incident ${incidentKey} ${actionType}d successfully.`, false);
      await refreshDashboard();
    } catch (err) {
      showFormFeedback(err instanceof Error ? err.message : "Request failed.", true);
    }
  }

  function renderTargets(targets) {
    const grid = document.getElementById("targets-grid");
    const countLabel = document.getElementById("targets-count-label");
    const chartSelect = document.getElementById("chart-target-select");
    if (!grid || !countLabel || !chartSelect) return;

    countLabel.textContent = `${targets.length} target${targets.length === 1 ? "" : "s"}`;

    const prevSelect = state.selectedTarget;
    chartSelect.replaceChildren();
    targets.forEach((t) => {
      const opt = el("option", "", `${t.name} (${t.mode.toUpperCase()})`);
      opt.value = t.name;
      if (t.name === prevSelect) opt.selected = true;
      chartSelect.appendChild(opt);
    });

    if (targets.length === 0) {
      const empty = el(
        "div",
        "col-span-full bg-slate-900 border border-dashed border-slate-700 rounded-lg p-6 text-center text-xs font-mono text-slate-400",
        "No targets registered yet. Add a website URL above or point your Python SDK to POST /api/ingest/metrics."
      );
      grid.replaceChildren(empty);
      return;
    }

    const cards = targets.map((t) => {
      const card = el(
        "article",
        `bg-slate-900 border rounded-lg p-4 flex flex-col gap-3 cursor-pointer transition-colors ${
          state.selectedTarget === t.name
            ? "border-indigo-400"
            : "border-slate-800 hover:border-slate-700"
        }`
      );
      card.addEventListener("click", () => {
        state.selectedTarget = t.name;
        refreshDashboard();
      });

      const header = el("div", "flex items-start justify-between gap-2");
      const titleBox = el("div", "min-w-0");
      const nameRow = el("div", "flex items-center gap-2");
      nameRow.appendChild(el("h3", "text-sm font-semibold text-white truncate", t.name));
      nameRow.appendChild(
        el(
          "span",
          "text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300 uppercase",
          t.mode
        )
      );
      titleBox.appendChild(nameRow);
      titleBox.appendChild(
        el(
          "p",
          "text-xs font-mono text-slate-400 truncate mt-0.5",
          t.url ? t.url : `service=${t.service_name} (${t.component})`
        )
      );
      header.appendChild(titleBox);

      header.appendChild(
        el(
          "span",
          `text-[11px] font-mono px-2 py-0.5 rounded-full border uppercase shrink-0 ${statusBadgeClasses(
            t.status
          )}`,
          t.status
        )
      );
      card.appendChild(header);

      const m = t.latest_metric;
      const metricsRow = el("div", "grid grid-cols-3 gap-2 bg-slate-950 border border-slate-800 rounded p-2.5 text-xs font-mono");
      const p95Col = el("div");
      p95Col.appendChild(el("div", "text-slate-500 text-[10px]", "p95 / p50"));
      p95Col.appendChild(
        el(
          "div",
          "text-slate-100",
          m ? `${Math.round(m.p95_ms)} / ${Math.round(m.p50_ms)}ms` : "— / —"
        )
      );
      metricsRow.appendChild(p95Col);

      const baseCol = el("div");
      baseCol.appendChild(el("div", "text-slate-500 text-[10px]", "Baseline"));
      baseCol.appendChild(
        el(
          "div",
          "text-slate-200",
          t.baseline_median_ms !== null ? `${Math.round(t.baseline_median_ms)}ms` : `Learning (${t.baseline_samples_count}/12)`
        )
      );
      metricsRow.appendChild(baseCol);

      const errCol = el("div");
      errCol.appendChild(el("div", "text-slate-500 text-[10px]", t.mode === "url" ? "HTTP" : "Err Rate"));
      errCol.appendChild(
        el(
          "div",
          m && !m.health_ok ? "text-rose-300" : "text-emerald-300",
          t.mode === "url"
            ? m && m.http_status
              ? `HTTP ${m.http_status}`
              : m && !m.health_ok
              ? "ERR"
              : "—"
            : m
            ? `${(m.error_rate * 100).toFixed(1)}%`
            : "—"
        )
      );
      metricsRow.appendChild(errCol);
      card.appendChild(metricsRow);

      const footer = el("div", "flex items-center justify-between text-xs font-mono");
      footer.appendChild(
        el(
          "span",
          t.active_incident_key ? "text-rose-300" : "text-slate-400",
          t.active_incident_key
            ? `Active: ${t.active_incident_key}`
            : `Streak: ${t.consecutive_anomalies}/3 anomalies`
        )
      );

      if (t.mode === "url") {
        const delBtn = el(
          "button",
          "text-xs font-mono text-rose-400 hover:text-rose-300 cursor-pointer",
          "Remove"
        );
        delBtn.type = "button";
        delBtn.addEventListener("click", async (ev) => {
          ev.stopPropagation();
          await fetch(`/api/targets/${encodeURIComponent(t.name)}`, { method: "DELETE" });
          if (state.selectedTarget === t.name) state.selectedTarget = null;
          await refreshDashboard();
        });
        footer.appendChild(delBtn);
      }
      card.appendChild(footer);

      return card;
    });

    grid.replaceChildren(...cards);
  }

  function renderChart(targets, series, selectedName) {
    const canvas = document.getElementById("latency-chart");
    const subtitle = document.getElementById("chart-subtitle");
    if (!canvas || typeof Chart === "undefined") return;

    const target = targets.find((t) => t.name === selectedName) || targets[0];
    const baseline = target && target.baseline_median_ms ? target.baseline_median_ms : 0;
    const threshold = Math.max(2.5 * baseline, 350);

    if (subtitle) {
      subtitle.textContent = target
        ? `${target.name} • Baseline: ${baseline ? Math.round(baseline) + "ms" : "Learning"} • Anomaly Threshold: ${Math.round(threshold)}ms`
        : "Threshold = max(2.5 × baseline median, 350ms)";
    }

    const labels = series.map((pt) => pt.timestamp.slice(11, 19));
    const p95Data = series.map((pt) => pt.p95_ms);
    const p50Data = series.map((pt) => pt.p50_ms);
    const threshData = series.map(() => threshold);

    if (!state.chart) {
      state.chart = new Chart(canvas.getContext("2d"), {
        type: "line",
        data: {
          labels,
          datasets: [
            {
              label: "p95_ms",
              data: p95Data,
              borderColor: "#818cf8",
              backgroundColor: "rgba(129, 140, 248, 0.15)",
              tension: 0.25,
              borderWidth: 2,
            },
            {
              label: "p50_ms",
              data: p50Data,
              borderColor: "#34d399",
              tension: 0.25,
              borderWidth: 1.5,
            },
            {
              label: "Threshold (ms)",
              data: threshData,
              borderColor: "#fb7185",
              borderDash: [5, 5],
              pointRadius: 0,
              borderWidth: 1.5,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          scales: {
            x: { ticks: { color: "#94a3b8", maxTicksLimit: 8 }, grid: { color: "#1e293b" } },
            y: { beginAtZero: true, ticks: { color: "#94a3b8" }, grid: { color: "#1e293b" } },
          },
          plugins: {
            legend: { labels: { color: "#cbd5e1", font: { size: 11 } } },
          },
        },
      });
    } else {
      state.chart.data.labels = labels;
      state.chart.data.datasets[0].data = p95Data;
      state.chart.data.datasets[1].data = p50Data;
      state.chart.data.datasets[2].data = threshData;
      state.chart.update();
    }
  }

  function renderLogs(logs) {
    const container = document.getElementById("logs-container");
    if (!container) return;

    if (!logs || logs.length === 0) {
      container.replaceChildren(
        el("div", "text-slate-500", "Waiting for telemetry or probe logs...")
      );
      return;
    }

    const rows = logs.map((lg) => {
      const row = el("div", "flex items-start gap-2 leading-relaxed");
      const badge = el(
        "button",
        "text-[11px] px-1.5 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-indigo-300 shrink-0 cursor-pointer",
        lg.log_id
      );
      badge.type = "button";
      badge.addEventListener("click", () => loadEvidence("log", lg.log_id));
      row.appendChild(badge);

      const lvlClass =
        lg.level === "ERR"
          ? "text-rose-400"
          : lg.level === "WRN"
          ? "text-amber-300"
          : "text-emerald-300";
      row.appendChild(el("span", `${lvlClass} shrink-0`, lg.level));
      row.appendChild(el("span", "text-slate-400 shrink-0", `[${lg.target_name}]`));
      row.appendChild(el("span", "text-slate-200 break-all", lg.message));
      return row;
    });

    container.replaceChildren(...rows);
  }

  function renderIncidents(incidents) {
    const select = document.getElementById("incident-select");
    const panel = document.getElementById("incident-detail-panel");
    if (!select || !panel) return;

    select.replaceChildren();
    if (!incidents || incidents.length === 0) {
      const opt = el("option", "", "No incidents opened");
      opt.value = "";
      select.appendChild(opt);
      panel.replaceChildren(
        el(
          "div",
          "bg-slate-950 border border-slate-800 rounded p-4 text-xs font-mono text-slate-400",
          "Detector armed: opens an incident after 3 consecutive anomalous windows (120s cooldown)."
        )
      );
      return;
    }

    incidents.forEach((inc) => {
      const opt = el("option", "", `${inc.incident_key} • ${inc.target_name} (${inc.status})`);
      opt.value = inc.incident_key;
      if (inc.incident_key === state.selectedIncidentKey) opt.selected = true;
      select.appendChild(opt);
    });

    const inc =
      incidents.find((i) => i.incident_key === state.selectedIncidentKey) || incidents[0];
    state.selectedIncidentKey = inc.incident_key;

    const nodes = [];

    // Status + Trigger Banner
    const topBox = el("div", "bg-slate-950 border border-slate-800 rounded p-3 space-y-2");
    const topRow = el("div", "flex items-center justify-between gap-2");
    topRow.appendChild(el("span", "text-sm font-mono font-semibold text-white", `${inc.incident_key} (${inc.mode.toUpperCase()})`));
    topRow.appendChild(
      el(
        "span",
        `text-[11px] font-mono px-2 py-0.5 rounded-full border uppercase ${statusBadgeClasses(
          inc.status
        )}`,
        inc.status
      )
    );
    topBox.appendChild(topRow);
    topBox.appendChild(el("p", "text-xs font-mono text-slate-300", inc.trigger_reason));
    nodes.push(topBox);

    // AI Root-Cause Diagnosis + Clickable Evidence IDs
    const aiBox = el("div", "bg-slate-950 border border-slate-800 rounded p-3 space-y-2");
    aiBox.appendChild(el("h3", "text-xs font-semibold text-indigo-300 uppercase tracking-wider", "AI Root-Cause Diagnosis"));
    if (!inc.ai_diagnosis) {
      aiBox.appendChild(el("p", "text-xs font-mono text-slate-400", "Running Gemini investigation..."));
    } else {
      const ai = inc.ai_diagnosis;
      aiBox.appendChild(el("p", "text-xs text-slate-200 leading-relaxed", ai.root_cause));
      aiBox.appendChild(
        el(
          "div",
          "text-[11px] font-mono text-slate-400",
          `Model: ${ai.model} • Recommended: ${ai.recommended_action} • Confidence: ${ai.confidence_score}%`
        )
      );

      const evWrap = el("div", "flex flex-wrap items-center gap-1.5 pt-1");
      evWrap.appendChild(el("span", "text-[11px] font-mono text-slate-400", "Evidence:"));
      (ai.cited_metric_ids || []).forEach((mid) => {
        const btn = el(
          "button",
          "text-[11px] font-mono px-2 py-0.5 rounded bg-indigo-500/20 border border-indigo-400/40 text-indigo-200 hover:bg-indigo-500/30 cursor-pointer",
          mid
        );
        btn.type = "button";
        btn.addEventListener("click", () => loadEvidence("metric", mid));
        evWrap.appendChild(btn);
      });
      (ai.cited_log_ids || []).forEach((lid) => {
        const btn = el(
          "button",
          "text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-400/40 text-emerald-200 hover:bg-emerald-500/30 cursor-pointer",
          lid
        );
        btn.type = "button";
        btn.addEventListener("click", () => loadEvidence("log", lid));
        evWrap.appendChild(btn);
      });
      aiBox.appendChild(evWrap);
    }
    nodes.push(aiBox);

    // Approve / Reject Gate
    if (inc.status === "awaiting_approval" || inc.status === "open") {
      const gateBox = el("div", "flex flex-wrap items-center gap-2");
      const recommended = inc.ai_diagnosis
        ? inc.ai_diagnosis.recommended_action
        : inc.mode === "sdk"
        ? "restart_worker"
        : "verify_and_monitor";

      const approveBtn = el(
        "button",
        "flex-1 px-3 py-2 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium cursor-pointer whitespace-nowrap",
        `Approve (${recommended})`
      );
      approveBtn.type = "button";
      approveBtn.addEventListener("click", () =>
        decideIncident(inc.incident_key, "approve", recommended)
      );

      const rejectBtn = el(
        "button",
        "px-3 py-2 rounded bg-slate-800 hover:bg-rose-600/80 border border-slate-700 text-slate-200 text-xs font-medium cursor-pointer whitespace-nowrap",
        "Reject / Escalate"
      );
      rejectBtn.type = "button";
      rejectBtn.addEventListener("click", () =>
        decideIncident(inc.incident_key, "reject", null)
      );

      gateBox.appendChild(approveBtn);
      gateBox.appendChild(rejectBtn);
      nodes.push(gateBox);
    }

    // Before / After Verification Metrics
    const verifBox = el("div", "bg-slate-950 border border-slate-800 rounded p-3 space-y-2");
    verifBox.appendChild(
      el(
        "div",
        "flex items-center justify-between text-xs font-mono",
        ""
      )
    );
    verifBox.firstChild.appendChild(el("span", "text-slate-300 font-semibold", "Verification (Before vs. After)"));
    verifBox.firstChild.appendChild(
      el(
        "span",
        "text-indigo-300",
        `Healthy streak: ${inc.verification_healthy_streak}/${inc.verification_target_streak}`
      )
    );

    const grid = el("div", "grid grid-cols-2 gap-2 text-xs font-mono");
    const beforeCard = el("div", "bg-slate-900 border border-slate-800 rounded p-2");
    beforeCard.appendChild(el("div", "text-slate-500 text-[10px]", "Before Remediation"));
    beforeCard.appendChild(
      el(
        "div",
        "text-rose-300",
        `p95: ${inc.before_p95_ms !== null ? Math.round(inc.before_p95_ms) + "ms" : "—"} • err: ${
          inc.before_error_rate !== null ? (inc.before_error_rate * 100).toFixed(1) + "%" : "—"
        }`
      )
    );
    const afterCard = el("div", "bg-slate-900 border border-slate-800 rounded p-2");
    afterCard.appendChild(el("div", "text-slate-500 text-[10px]", "After Verification"));
    afterCard.appendChild(
      el(
        "div",
        inc.after_p95_ms !== null ? "text-emerald-300" : "text-slate-400",
        `p95: ${inc.after_p95_ms !== null ? Math.round(inc.after_p95_ms) + "ms" : "Pending"} • err: ${
          inc.after_error_rate !== null ? (inc.after_error_rate * 100).toFixed(1) + "%" : "—"
        }`
      )
    );
    grid.appendChild(beforeCard);
    grid.appendChild(afterCard);
    verifBox.appendChild(grid);
    nodes.push(verifBox);

    // Timeline
    if (inc.timeline && inc.timeline.length > 0) {
      const tlBox = el("div", "bg-slate-950 border border-slate-800 rounded p-3 space-y-2");
      tlBox.appendChild(el("h3", "text-xs font-semibold text-slate-300 uppercase tracking-wider", "Timeline"));
      inc.timeline.forEach((ev) => {
        const item = el("div", "border-l-2 border-slate-700 pl-2.5 py-0.5");
        item.appendChild(el("div", "text-xs font-medium text-slate-200", ev.title));
        item.appendChild(el("div", "text-[11px] font-mono text-slate-400", ev.detail));
        tlBox.appendChild(item);
      });
      nodes.push(tlBox);
    }

    panel.replaceChildren(...nodes);
  }

  async function refreshDashboard() {
    const query = state.selectedTarget
      ? `?target=${encodeURIComponent(state.selectedTarget)}`
      : "";
    try {
      const resp = await fetch(`/api/dashboard${query}`);
      if (!resp.ok) return;
      const data = await resp.json();
      state.dashboard = data;
      if (!state.selectedTarget && data.selected_target) {
        state.selectedTarget = data.selected_target;
      }

      const modelBadge = document.getElementById("llm-model-badge");
      if (modelBadge && data.llm_model) {
        modelBadge.textContent = `Model: ${data.llm_model}`;
      }

      renderTargets(data.targets || []);
      renderChart(data.targets || [], data.series || [], state.selectedTarget);
      renderLogs(data.recent_logs || []);
      renderIncidents(data.incidents || []);
    } catch {
      // Keep current view on transient fetch issue
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.getElementById("add-target-form");
    if (form) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const nameInput = document.getElementById("target-name-input");
        const urlInput = document.getElementById("target-url-input");
        const name = nameInput.value.trim();
        const url = urlInput.value.trim();
        if (!name || !url) return;

        try {
          const resp = await fetch("/api/targets", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name, url }),
          });
          const data = await resp.json();
          if (!resp.ok) {
            showFormFeedback(data.detail || "Failed to register URL target.", true);
            return;
          }
          nameInput.value = "";
          urlInput.value = "";
          state.selectedTarget = data.name;
          showFormFeedback(`Registered ${data.name} (${data.url}) — polling every 5s.`, false);
          await refreshDashboard();
        } catch (err) {
          showFormFeedback(err instanceof Error ? err.message : "Network error.", true);
        }
      });
    }

    const chartSelect = document.getElementById("chart-target-select");
    if (chartSelect) {
      chartSelect.addEventListener("change", (e) => {
        state.selectedTarget = e.target.value || null;
        refreshDashboard();
      });
    }

    const incidentSelect = document.getElementById("incident-select");
    if (incidentSelect) {
      incidentSelect.addEventListener("change", (e) => {
        state.selectedIncidentKey = e.target.value || null;
        if (state.dashboard) {
          renderIncidents(state.dashboard.incidents || []);
        }
      });
    }

    const closeEvBtn = document.getElementById("close-evidence-btn");
    if (closeEvBtn) {
      closeEvBtn.addEventListener("click", () => {
        const inspector = document.getElementById("evidence-inspector");
        if (inspector) inspector.classList.add("hidden");
      });
    }

    refreshDashboard();
    window.setInterval(refreshDashboard, 2000);
  });
})();
