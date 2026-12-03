const state = {
  mode: "benchmark",
  selectedBenchmark: null,
  currentRunId: null,
  currentRun: null,
  eventSource: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function setNodeState(id, cls) {
  const el = $(`#${id}`);
  if (!el) return;
  el.classList.remove("active", "done", "warn", "err");
  if (cls) el.classList.add(cls);
}

function resetDag() {
  ["node-triage", "node-security", "node-logic", "node-synth", "node-sandbox"].forEach((id) => setNodeState(id, ""));
}

function updateDagFromEvent(ev) {
  const map = {
    triage: "node-triage",
    security_auditor: "node-security",
    logic_hunter: "node-logic",
    patch_synthesizer: "node-synth",
    sandbox_verifier: "node-sandbox",
  };
  const nodeId = map[ev.stage] || map[ev.agent];
  if (!nodeId) return;
  if (ev.status === "started" || ev.status === "progress") setNodeState(nodeId, "active");
  else if (ev.status === "completed") setNodeState(nodeId, "done");
  else if (ev.status === "warning") setNodeState(nodeId, "warn");
  else if (ev.status === "error") setNodeState(nodeId, "err");
}

function renderDiff(diffText) {
  const box = $("#diff-view");
  if (!diffText || !diffText.trim()) {
    box.textContent = "No diff generated yet.";
    $("#download-patch-btn").disabled = true;
    return;
  }
  $("#download-patch-btn").disabled = false;
  const html = diffText
    .split("\n")
    .map((line) => {
      if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")) {
        return `<span class="diff-hdr">${esc(line)}</span>`;
      }
      if (line.startsWith("+")) return `<span class="diff-add">${esc(line)}</span>`;
      if (line.startsWith("-")) return `<span class="diff-del">${esc(line)}</span>`;
      return `<span>${esc(line)}</span>\n`;
    })
    .join("");
  box.innerHTML = html;
}

function renderRunDetail(run) {
  state.currentRun = run;
  $("#active-run-title").textContent = run.project_name || "Run Details";
  const badge = $("#active-run-badge");
  badge.textContent = (run.status || "idle").toUpperCase();
  badge.className =
    "pill " +
    (run.status === "healed"
      ? "pill-ok"
      : run.status === "running" || run.status === "queued"
      ? "pill-info"
      : run.status === "partial"
      ? "pill-warn"
      : "pill-err");

  const initTot = (run.initial_passed || 0) + (run.initial_failed || 0);
  const finTot = (run.final_passed || 0) + (run.final_failed || 0);
  $("#kpi-tests").textContent =
    initTot > 0 || finTot > 0
      ? `${run.initial_passed}/${initTot} → ${run.final_passed}/${finTot}`
      : "—";
  $("#kpi-sec").textContent = `${run.initial_security_issues ?? 0} → ${run.final_security_issues ?? 0}`;
  $("#kpi-rounds").textContent = `${run.rounds_used ?? 0}`;
  $("#kpi-latency").textContent = run.total_duration_ms ? `${(run.total_duration_ms / 1000).toFixed(1)}s` : "—";

  // Trace
  const trace = $("#trace-log");
  if (run.events && run.events.length) {
    trace.innerHTML = run.events
      .map(
        (ev) => `
      <div class="trace-row ${esc(ev.status)}">
        <div class="trace-meta">
          <span><strong>[${esc(ev.stage)}]</strong> ${esc(ev.agent)}</span>
          <span>#${ev.seq} · ${esc((ev.timestamp || "").slice(11, 19))}</span>
        </div>
        <div>${esc(ev.message)}</div>
      </div>`
      )
      .join("");
    resetDag();
    run.events.forEach(updateDagFromEvent);
  }

  // Diff
  renderDiff(run.final_diff || "");

  // Findings
  const fBox = $("#findings-view");
  const blocks = [];
  (run.initial_security || []).forEach((s) => {
    blocks.push(`
      <div class="finding-card">
        <span class="sev-${esc(s.severity)}">[${esc(s.severity).toUpperCase()} · ${esc(s.cwe)}]</span>
        <strong>${esc(s.file_path)}:${s.line}</strong> — ${esc(s.message)}
        ${s.snippet ? `<div style="margin-top:4px;color:#8fa3c7;font-family:monospace">${esc(s.snippet)}</div>` : ""}
      </div>`);
  });
  (run.specialist_findings || []).forEach((sp) => {
    blocks.push(`
      <div class="finding-card">
        <span class="sev-${esc(sp.severity)}">[${esc(sp.agent)}] ${esc(sp.title)}</span>
        <div style="margin-top:4px">${esc(sp.root_cause)}</div>
        <div style="margin-top:4px;color:#34d399">Fix: ${esc(sp.recommended_fix)}</div>
      </div>`);
  });
  fBox.innerHTML = blocks.length ? blocks.join("") : `<div class="empty-state">No issues reported.</div>`;

  // Terminal output
  const term = [];
  if (run.initial_sandbox) {
    term.push(`=== INITIAL SANDBOX RUN (passed=${run.initial_sandbox.passed}, failed=${run.initial_sandbox.failed}) ===\n${run.initial_sandbox.output}`);
  }
  (run.iterations || []).forEach((it) => {
    term.push(
      `\n=== ROUND ${it.round_num} VERIFICATION (passed=${it.sandbox_result.passed}, failed=${it.sandbox_result.failed}, mode=${it.llm_mode}) ===\n${it.sandbox_result.output}`
    );
  });
  $("#terminal-view").textContent = term.join("\n") || "Sandbox output pending...";
}

function appendLiveEvent(ev) {
  updateDagFromEvent(ev);
  const trace = $("#trace-log");
  if (trace.querySelector(".empty-state")) trace.innerHTML = "";
  const div = document.createElement("div");
  div.className = `trace-row ${ev.status}`;
  div.innerHTML = `
    <div class="trace-meta">
      <span><strong>[${esc(ev.stage)}]</strong> ${esc(ev.agent)}</span>
      <span>#${ev.seq} · ${esc((ev.timestamp || "").slice(11, 19))}</span>
    </div>
    <div>${esc(ev.message)}</div>`;
  trace.appendChild(div);
  trace.scrollTop = trace.scrollHeight;
}

async function loadHealth() {
  try {
    const r = await fetch("/api/health").then((x) => x.json());
    $("#provider-pill").textContent = `LLM: ${r.llm_provider}`;
  } catch {
    $("#health-pill").textContent = "● Offline";
    $("#health-pill").className = "pill pill-err";
  }
}

async function loadBenchmarks() {
  const data = await fetch("/api/benchmarks").then((x) => x.json());
  const list = $("#benchmark-list");
  list.innerHTML = data.benchmarks
    .map(
      (b, idx) => `
    <div class="bench-item ${idx === 0 ? "selected" : ""}" data-id="${esc(b.id)}">
      <div class="bench-title">${esc(b.name)}</div>
      <div class="bench-desc">${esc(b.description)}</div>
      <div class="bench-meta"><span>${esc(b.category)}</span>·<span>${b.file_count} files</span></div>
    </div>`
    )
    .join("");
  if (data.benchmarks.length) state.selectedBenchmark = data.benchmarks[0].id;

  $$(".bench-item").forEach((el) => {
    el.addEventListener("click", () => {
      $$(".bench-item").forEach((x) => x.classList.remove("selected"));
      el.classList.add("selected");
      state.selectedBenchmark = el.dataset.id;
    });
  });
}

async function loadHistory() {
  const data = await fetch("/api/runs").then((x) => x.json());
  const box = $("#run-history");
  if (!data.runs.length) {
    box.innerHTML = `<div class="hint">No runs yet.</div>`;
    return;
  }
  box.innerHTML = data.runs
    .map(
      (r) => `
    <div class="history-item" data-run="${esc(r.run_id)}">
      <div style="display:flex;justify-content:space-between;gap:6px">
        <strong>${esc(r.project_name.slice(0, 32))}</strong>
        <span class="pill ${r.status === "healed" ? "pill-ok" : r.status === "partial" ? "pill-warn" : "pill-info"}">${esc(r.status)}</span>
      </div>
      <div class="hint" style="margin-top:4px">Tests: ${r.initial_passed}→${r.final_passed} · CWEs: ${r.initial_security_issues}→${r.final_security_issues}</div>
    </div>`
    )
    .join("");

  $$(".history-item").forEach((el) => {
    el.addEventListener("click", async () => {
      const detail = await fetch(`/api/runs/${el.dataset.run}`).then((x) => x.json());
      renderRunDetail(detail);
    });
  });
}

async function launchRun() {
  const btn = $("#launch-btn");
  btn.disabled = true;
  btn.textContent = "⏳ Orchestrating Agents...";
  resetDag();
  $("#trace-log").innerHTML = "";
  $("#active-run-badge").textContent = "RUNNING";
  $("#active-run-badge").className = "pill pill-info";

  const payload = {
    max_rounds: Number($("#max-rounds").value),
    allow_test_edits: !$("#anti-tamper").checked,
    api_key_override: $("#api-key-override").value.trim() || null,
    base_url_override: $("#base-url-override").value.trim() || null,
    model_override: $("#model-override").value.trim() || null,
  };

  if (state.mode === "benchmark") {
    payload.benchmark_id = state.selectedBenchmark;
  } else if (state.mode === "github") {
    payload.github_url = $("#github-url-input").value.trim();
  } else {
    payload.project_name = "Custom Python Snippet";
    payload.files = {
      "solution.py": $("#custom-code").value,
      "test_solution.py": $("#custom-test").value,
    };
  }

  try {
    const resp = await fetch("/api/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const res = await resp.json();
    if (!resp.ok) throw new Error(res.detail || "Failed to launch run");

    state.currentRunId = res.run_id;
    $("#active-run-title").textContent = res.project_name;
    if (state.eventSource) state.eventSource.close();

    const es = new EventSource(`/api/runs/${res.run_id}/stream`);
    state.eventSource = es;
    es.onmessage = (msg) => {
      const ev = JSON.parse(msg.data);
      appendLiveEvent(ev);
    };
    es.addEventListener("done", async () => {
      es.close();
      const detail = await fetch(`/api/runs/${res.run_id}`).then((x) => x.json());
      renderRunDetail(detail);
      loadHistory();
      btn.disabled = false;
      btn.textContent = "🚀 Launch Autonomous Self-Healing";
    });
    es.onerror = async () => {
      es.close();
      const detail = await fetch(`/api/runs/${res.run_id}`).then((x) => x.json());
      renderRunDetail(detail);
      loadHistory();
      btn.disabled = false;
      btn.textContent = "🚀 Launch Autonomous Self-Healing";
    };
  } catch (err) {
    alert(err.message);
    btn.disabled = false;
    btn.textContent = "🚀 Launch Autonomous Self-Healing";
  }
}

// Event listeners
$$(".mode-btn").forEach((b) => {
  b.addEventListener("click", () => {
    $$(".mode-btn").forEach((x) => x.classList.remove("active"));
    $$(".mode-pane").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    state.mode = b.dataset.mode;
    $(`#pane-${state.mode}`).classList.add("active");
  });
});

$$(".tab-btn").forEach((b) => {
  b.addEventListener("click", () => {
    $$(".tab-btn").forEach((x) => x.classList.remove("active"));
    $$(".tab-pane").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    $(`#tab-${b.dataset.tab}`).classList.add("active");
  });
});

$("#launch-btn").addEventListener("click", launchRun);
$("#refresh-runs-btn").addEventListener("click", loadHistory);
$("#download-patch-btn").addEventListener("click", () => {
  if (!state.currentRun || !state.currentRun.final_diff) return;
  const blob = new Blob([state.currentRun.final_diff], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${state.currentRun.run_id}.patch`;
  a.click();
});

loadHealth();
loadBenchmarks();
loadHistory();
