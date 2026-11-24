"use strict";

/* Autonomous Mission Control v2 — Zero-DOM-XSS Client
 * Uses strictly document.createElement + textContent (no raw HTML injection sinks)
 * so require-trusted-types-for 'script' is satisfied natively.
 */

const POLL_INTERVAL_MS = 3000;
let pollTimer = null;
let lastSnapshot = null;
let activeProjectId = null;
let selectedAgentId = null;
let lastStagingSignature = null;
let pendingApproveItemId = null;
const lastSectionSigs = { tabs: null, agents: null, tasks: null, decisions: null, audit: null };

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function statusBadge(value) {
  const raw = String(value || "unknown");
  const low = raw.toLowerCase();
  let cls = "badge badge-neutral";
  if (low === "passed" || low === "pass" || low === "done" || low === "ok" || low === "active") {
    cls = "badge badge-ok";
  } else if (low === "in_progress" || low === "pending" || low === "inconclusive" || low === "idle") {
    cls = "badge badge-warn";
  } else if (low === "failed" || low === "fail" || low === "blocked" || low === "error" || low === "tripped" || low === "stopped") {
    cls = "badge badge-err";
  }
  return el("span", cls, raw);
}

function formatTime(isoStr) {
  if (!isoStr) return "—";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleTimeString("tr-TR", { hour12: false });
}

function renderProjectTabs(projects, currentId) {
  const list = Array.isArray(projects) ? projects : [];
  const sig = JSON.stringify({ list, currentId });
  if (sig === lastSectionSigs.tabs) return;
  lastSectionSigs.tabs = sig;

  const tablist = document.getElementById("project-tablist");
  clearNode(tablist);

  for (const proj of list) {
    const isSelected = proj.id === currentId;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", isSelected ? "true" : "false");
    btn.setAttribute("tabindex", isSelected ? "0" : "-1");
    btn.dataset.projectId = proj.id;

    const dotClass = (proj.emergencyStopped || proj.tripped)
      ? "tab-dot tab-dot-err"
      : (proj.activeAgentsCount > 0 ? "tab-dot tab-dot-ok" : "tab-dot");
    btn.appendChild(el("span", dotClass, ""));
    btn.appendChild(el("span", "", proj.name || proj.id));

    btn.addEventListener("click", () => {
      if (activeProjectId !== proj.id) {
        activeProjectId = proj.id;
        selectedAgentId = null;
        btn.scrollIntoView({ block: "nearest", inline: "nearest" });
        fetchSnapshot();
      }
    });

    btn.addEventListener("keydown", (e) => {
      const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
      const idx = tabs.indexOf(btn);
      let nextIdx = -1;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx >= 0 && tabs[nextIdx]) {
        e.preventDefault();
        tabs[nextIdx].focus();
        tabs[nextIdx].click();
      }
    });

    tablist.appendChild(btn);
  }
}

function renderAgents(agents) {
  const list = Array.isArray(agents) ? agents : [];
  const sig = JSON.stringify({ list, selectedAgentId });
  if (sig === lastSectionSigs.agents) return;
  lastSectionSigs.agents = sig;

  const tbody = document.getElementById("agents-tbody");
  const empty = document.getElementById("agents-empty");
  const countEl = document.getElementById("agents-count");
  const resetBtn = document.getElementById("reset-agent-filter");

  clearNode(tbody);
  countEl.textContent = `${list.length} ajan`;
  resetBtn.hidden = !selectedAgentId;

  if (list.length === 0) {
    empty.hidden = false;
    return;
  }
  empty.hidden = true;

  for (const agent of list) {
    const tr = document.createElement("tr");
    const shortId = String(agent.conversationId || "default").slice(0, 8);
    tr.appendChild(el("th", "", `${agent.role || "primary"} (${shortId})`));

    const stTd = document.createElement("td");
    stTd.appendChild(statusBadge(agent.status || "idle"));
    tr.appendChild(stTd);

    tr.appendChild(el("td", "", agent.lastUserInput || "—"));

    const toolTd = document.createElement("td");
    toolTd.appendChild(el("code", "", agent.lastTool || "—"));
    tr.appendChild(toolTd);

    tr.appendChild(
      el("td", "mono-muted", `${agent.callsLastMinute ?? 0}/dk · hata:${agent.consecutiveErrors ?? 0}`)
    );

    const filterTd = document.createElement("td");
    const filterBtn = el(
      "button",
      "btn btn-small",
      selectedAgentId === agent.conversationId ? "Seçili" : "Logları Süz"
    );
    filterBtn.type = "button";
    filterBtn.addEventListener("click", () => {
      selectedAgentId = selectedAgentId === agent.conversationId ? null : agent.conversationId;
      if (lastSnapshot) {
        renderAgents(lastSnapshot.agents);
        renderAudit(lastSnapshot.auditEntries);
      }
    });
    filterTd.appendChild(filterBtn);
    tr.appendChild(filterTd);

    tbody.appendChild(tr);
  }
}

function renderTasks(taskState) {
  const sig = JSON.stringify(taskState || null);
  if (sig === lastSectionSigs.tasks) return;
  lastSectionSigs.tasks = sig;

  const tbody = document.getElementById("tasks-tbody");
  const empty = document.getElementById("tasks-empty");
  const goalText = document.getElementById("goal-text");
  const progressSummary = document.getElementById("progress-summary");
  const barWrap = document.getElementById("progress-bar-wrap");
  const barFill = document.getElementById("progress-bar-fill");
  const constraintsWrap = document.getElementById("constraints-wrap");
  const constraintsList = document.getElementById("constraints-list");

  clearNode(tbody);
  clearNode(constraintsList);

  if (!taskState) {
    goalText.textContent = "Aktif görev dosyası bulunamadı (.agent-state/task_state.json).";
    progressSummary.textContent = "0 / 0 görev";
    barFill.style.inlineSize = "0%";
    barWrap.setAttribute("aria-valuenow", "0");
    constraintsWrap.hidden = true;
    empty.hidden = false;
    return;
  }

  empty.hidden = true;
  goalText.textContent = taskState.goal || "(Hedef belirtilmemiş)";

  const constraints = Array.isArray(taskState.non_negotiable_constraints)
    ? taskState.non_negotiable_constraints
    : [];
  if (constraints.length > 0) {
    constraintsWrap.hidden = false;
    for (const item of constraints) {
      constraintsList.appendChild(el("li", "", item));
    }
  } else {
    constraintsWrap.hidden = true;
  }

  const tasks = Array.isArray(taskState.tasks) ? taskState.tasks : [];
  const passed = tasks.filter((t) => String(t.status || "").toLowerCase() === "passed").length;
  const pct = tasks.length > 0 ? Math.round((passed / tasks.length) * 100) : 0;
  progressSummary.textContent = `${passed} / ${tasks.length} görev tamamlandı (%${pct})`;
  barFill.style.inlineSize = `${pct}%`;
  barWrap.setAttribute("aria-valuenow", String(pct));

  for (const task of tasks) {
    const tr = document.createElement("tr");
    tr.appendChild(el("th", "", task.id || "—"));
    tr.appendChild(el("td", "", task.title || "—"));

    const statusTd = document.createElement("td");
    statusTd.appendChild(statusBadge(task.status || "pending"));
    tr.appendChild(statusTd);

    const verdictTd = document.createElement("td");
    verdictTd.appendChild(statusBadge(task.last_verdict || "INCONCLUSIVE"));
    tr.appendChild(verdictTd);

    tr.appendChild(el("td", "mono-muted", `${task.attempts ?? 0} / ${task.max_attempts ?? 3}`));

    const cmdTd = document.createElement("td");
    cmdTd.appendChild(el("code", "", task.verification_cmd || "—"));
    tr.appendChild(cmdTd);

    tbody.appendChild(tr);
  }
}

function renderDecisions(decisions) {
  const sig = JSON.stringify(Array.isArray(decisions) ? decisions : []);
  if (sig === lastSectionSigs.decisions) return;
  lastSectionSigs.decisions = sig;

  const tbody = document.getElementById("decisions-tbody");
  const empty = document.getElementById("decisions-empty");
  clearNode(tbody);

  if (!Array.isArray(decisions) || decisions.length === 0) {
    empty.hidden = false;
    return;
  }
  empty.hidden = true;

  for (const row of decisions) {
    const tr = document.createElement("tr");
    tr.appendChild(el("th", "", row.id || "—"));
    tr.appendChild(el("td", "", row.topic || "—"));
    tr.appendChild(el("td", "", row.decision || "—"));
    tr.appendChild(el("td", "mono-muted", row.rationale || "—"));
    tbody.appendChild(tr);
  }
}

function renderAudit(entries) {
  const list = Array.isArray(entries) ? entries : [];
  const errorsOnly = document.getElementById("errors-only").checked;
  const sig = JSON.stringify({ list, selectedAgentId, errorsOnly });
  if (sig === lastSectionSigs.audit) return;
  lastSectionSigs.audit = sig;

  const tbody = document.getElementById("audit-tbody");
  const empty = document.getElementById("audit-empty");
  const countEl = document.getElementById("audit-count");
  const agentBadge = document.getElementById("audit-agent-badge");

  clearNode(tbody);

  let activeList = list;
  if (selectedAgentId) {
    activeList = activeList.filter((e) => e.conversationId === selectedAgentId);
    agentBadge.hidden = false;
    agentBadge.textContent = `Ajan: ${selectedAgentId.slice(0, 8)}`;
  } else {
    agentBadge.hidden = true;
  }

  const filtered = errorsOnly ? activeList.filter((e) => e.exitStatus === "error") : activeList;
  countEl.textContent = `${filtered.length} kayıt`;

  if (filtered.length === 0) {
    empty.hidden = false;
    return;
  }
  empty.hidden = true;

  for (const entry of filtered) {
    const tr = document.createElement("tr");
    tr.appendChild(el("th", "", formatTime(entry.timestamp)));

    const shortConv = String(entry.conversationId || "default").slice(0, 6);
    tr.appendChild(el("td", "mono-muted", `${entry.agentRole || "primary"} (${shortConv})`));
    tr.appendChild(el("td", "", entry.toolName || "—"));

    const stTd = document.createElement("td");
    stTd.appendChild(statusBadge(entry.exitStatus || "ok"));
    tr.appendChild(stTd);

    const sha = String(entry.gitHeadSha || "NO_GIT").slice(0, 8);
    tr.appendChild(el("td", "mono-muted", sha));

    const detail = entry.error ? `${entry.summary} | HATA: ${entry.error}` : (entry.summary || "—");
    const detailTd = document.createElement("td");
    detailTd.appendChild(el("code", "", detail));
    tr.appendChild(detailTd);

    tbody.appendChild(tr);
  }
}

function renderSnapshot(data) {
  lastSnapshot = data;
  activeProjectId = data.activeProjectId || activeProjectId;

  renderProjectTabs(data.projects, activeProjectId);

  document.getElementById("project-name").textContent = data.projectName || "—";
  document.getElementById("git-head").textContent = `HEAD: ${String(data.gitHeadSha || "NO_GIT").slice(0, 8)}`;
  document.getElementById("last-updated").textContent = `Son güncelleme: ${formatTime(data.generatedAt)}`;
  document.getElementById("project-path-footer").textContent = data.projectPath || "";

  const tel = data.telemetry || {};
  const stopInfo = data.emergencyStop || {};
  const healthPill = document.getElementById("health-pill");
  const alertBanner = document.getElementById("alert-banner");
  const stopBtn = document.getElementById("emergency-stop-btn");
  const resumeBtn = document.getElementById("clear-stop-btn");
  const stopAllDialogBtn = document.getElementById("stop-all-dialog-btn");

  const multiProject = Array.isArray(data.projects) && data.projects.length > 1;
  stopAllDialogBtn.hidden = !multiProject;

  if (data.controlEnabled) {
    stopBtn.hidden = Boolean(stopInfo.active);
    resumeBtn.hidden = !(stopInfo.active || tel.tripped);
  } else {
    stopBtn.hidden = true;
    resumeBtn.hidden = true;
  }

  if (stopInfo.active) {
    healthPill.className = "badge badge-err";
    healthPill.textContent = "ACİL DURDURULDU";
    alertBanner.hidden = false;
    alertBanner.textContent = `Acil Durdurma Aktif: ${stopInfo.reason || "Operatör tarafından durduruldu."}`;
  } else if (tel.tripped) {
    healthPill.className = "badge badge-err";
    healthPill.textContent = "DEVRE KESİCİ TETİKLENDİ";
    alertBanner.hidden = false;
    alertBanner.textContent = `Devre Kesici Durdurdu: ${tel.tripReason || "İnsan incelemesi gerekiyor."}`;
  } else if (data.taskStateError) {
    healthPill.className = "badge badge-warn";
    healthPill.textContent = "DURUM HATASI";
    alertBanner.hidden = false;
    alertBanner.textContent = data.taskStateError;
  } else {
    healthPill.className = "badge badge-ok";
    healthPill.textContent = "ZERO-TRUST AKTİF";
    alertBanner.hidden = true;
  }

  document.getElementById("kpi-velocity").textContent = `${tel.callsLastMinute ?? 0} / ${tel.maxCallsPerMinute ?? 30}`;
  document.getElementById("kpi-errors").textContent = `${tel.consecutiveErrors ?? 0} / ${tel.maxConsecutiveErrors ?? 4}`;
  document.getElementById("kpi-replays").textContent = `${tel.duplicateReplayCount ?? 0} / ${tel.maxDuplicateMutatingReplays ?? 3}`;
  document.getElementById("kpi-verified").textContent = tel.headVerified ? "DOĞRULANDI (PASS)" : "BEKLENİYOR";
  const mins = Math.floor((tel.elapsedSeconds ?? 0) / 60);
  const maxMins = Math.floor((tel.maxWallClockSeconds ?? 1200) / 60);
  document.getElementById("kpi-elapsed").textContent = `Oturum süresi: ${mins} / ${maxMins} dk`;

  renderAgents(data.agents);
  renderTasks(data.taskState);
  renderStaging(data);
  renderDecisions(data.decisions);
  document.getElementById("progress-pre").textContent = data.progressTail || "Henüz PROGRESS.md kaydı yok.";
  document.getElementById("handoff-pre").textContent = data.handoffRaw || "Henüz HANDOFF.md kaydı yok.";
  renderAudit(data.auditEntries);
}

function isSafeMediaPath(url) {
  return typeof url === "string" && url.startsWith("/media/") && !url.includes("..");
}

function renderStaging(data) {
  const section = document.getElementById("staging-section");
  const grid = document.getElementById("staging-grid");
  const empty = document.getElementById("staging-empty");
  const note = document.getElementById("staging-mode-note");
  const enabled = Boolean(data.stagingMediaEnabled);
  const items = Array.isArray(data.stagingItems) ? data.stagingItems : [];

  if (!enabled) {
    section.hidden = true;
    clearNode(grid);
    lastStagingSignature = null;
    return;
  }

  section.hidden = false;
  note.textContent = `${items.length} öğe • staging/pending_review/`;

  const sig = JSON.stringify({ project: data.activeProjectId, control: Boolean(data.controlEnabled), items });
  if (sig === lastStagingSignature) {
    return;
  }
  lastStagingSignature = sig;

  clearNode(grid);
  if (items.length === 0) {
    empty.hidden = false;
    return;
  }
  empty.hidden = true;

  for (const item of items) {
    const card = el("article", "staging-card");
    if (isSafeMediaPath(item.videoUrl)) {
      const video = document.createElement("video");
      video.className = "staging-video";
      video.controls = true;
      video.setAttribute("loading", "lazy");
      video.preload = "none";
      video.playsInline = true;
      video.width = 270;
      video.height = 480;
      if (isSafeMediaPath(item.posterUrl)) {
        video.poster = item.posterUrl;
      }
      video.addEventListener("play", () => {
        for (const other of grid.querySelectorAll("video")) {
          if (other !== video && !other.paused) other.pause();
        }
      });
      const source = document.createElement("source");
      source.src = item.videoUrl;
      source.type = "video/mp4";
      video.appendChild(source);
      card.appendChild(video);
    }

    const body = el("div", "staging-body");
    body.appendChild(el("h3", "staging-title", item.title || item.id || "Staging Çıktısı"));

    const badges = el("div", "staging-badges");
    if (item.queued) {
      badges.appendChild(el("span", "badge badge-warn", item.queuedDryRun ? "Kuyrukta (Dry-Run)" : "Kuyrukta (Yayınlanıyor)"));
    } else {
      badges.appendChild(el("span", "badge badge-ok", "Onay Bekliyor"));
    }
    if (item.requiresAiDisclosure) {
      badges.appendChild(el("span", "badge badge-warn", "AI Disclosure Gerekli"));
    }
    body.appendChild(badges);

    const dur = Number.isFinite(Number(item.durationSec)) ? `${Number(item.durationSec).toFixed(1)}s` : "—";
    const size = Number.isFinite(Number(item.sizeMb)) ? `${Number(item.sizeMb).toFixed(2)} MB` : "—";
    const cost = Number.isFinite(Number(item.costUsd)) ? `$${Number(item.costUsd).toFixed(2)}` : "$0.00";
    body.appendChild(el("p", "staging-meta", `Süre: ${dur} • Boyut: ${size} • Maliyet: ${cost} • ID: ${item.id || "—"}`));

    const pubStatus = item.publishStatus && typeof item.publishStatus === "object" ? item.publishStatus : {};
    const pubKeys = Object.keys(pubStatus);
    if (pubKeys.length > 0) {
      const pubList = el("div", "publish-status-list");
      for (const plat of pubKeys) {
        const info = pubStatus[plat] || {};
        const st = String(info.status || "unknown");
        let cls = "badge badge-neutral";
        if (st === "published" || st === "draft" || st === "dry_run") cls = "badge badge-ok";
        else if (st === "missing_credentials" || st === "skipped_duplicate") cls = "badge badge-warn";
        else if (st === "error") cls = "badge badge-err";
        const chip = el("span", cls, `${plat}: ${st}`);
        if (info.message) chip.title = String(info.message);
        pubList.appendChild(chip);
      }
      body.appendChild(pubList);
    }

    const thumbs = Array.isArray(item.previewUrls) ? item.previewUrls.filter(isSafeMediaPath) : [];
    if (thumbs.length > 0) {
      const thumbRow = el("div", "staging-thumbs");
      for (const tUrl of thumbs) {
        const img = document.createElement("img");
        img.className = "staging-thumb";
        img.src = tUrl;
        img.alt = `${item.title || item.id || "staging"} önizleme karesi`;
        img.loading = "lazy";
        img.width = 68;
        img.height = 121;
        thumbRow.appendChild(img);
      }
      body.appendChild(thumbRow);
    }

    if (data.controlEnabled) {
      const actions = el("div", "staging-actions");
      const approveBtn = el("button", "btn btn-primary", item.queued ? "Kuyruğu Güncelle" : "Onayla & Yayınla");
      approveBtn.type = "button";
      approveBtn.addEventListener("click", () => {
        pendingApproveItemId = item.id;
        const dlg = document.getElementById("approve-publish-dialog");
        const desc = document.getElementById("approve-publish-desc");
        desc.textContent = `"${item.title || item.id}" videosu seçtiğiniz platformların yayın kuyruğuna eklenecektir.`;
        dlg.showModal();
      });
      actions.appendChild(approveBtn);
      body.appendChild(actions);
    }

    card.appendChild(body);
    grid.appendChild(card);
  }
}

async function fetchSnapshot() {
  try {
    const query = activeProjectId ? `?project=${encodeURIComponent(activeProjectId)}` : "";
    const resp = await fetch(`/api/snapshot${query}`, { cache: "no-store" });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const data = await resp.json();
    renderSnapshot(data);
  } catch (err) {
    const banner = document.getElementById("alert-banner");
    banner.hidden = false;
    banner.textContent = `Sunucuya ulaşılamıyor (${err.message}). Mission Control sunucusunun çalıştığını doğrulayın.`;
    const pill = document.getElementById("health-pill");
    pill.className = "badge badge-err";
    pill.textContent = "BAĞLANTI YOK";
  }
}

async function sendControlAction(endpoint, payload) {
  const resp = await fetch(endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Mission-Control-Action": "1",
    },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  await fetchSnapshot();
}

function isVideoOrDialogActive() {
  const grid = document.getElementById("staging-grid");
  if (grid) {
    for (const v of grid.querySelectorAll("video")) {
      if (!v.paused && !v.ended) return true;
    }
  }
  for (const dlg of document.querySelectorAll("dialog")) {
    if (dlg.open) return true;
  }
  return false;
}

function updatePolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (document.getElementById("auto-refresh").checked) {
    pollTimer = setInterval(() => {
      if (!isVideoOrDialogActive()) {
        fetchSnapshot();
      }
    }, POLL_INTERVAL_MS);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const dialog = document.getElementById("confirm-stop-dialog");
  const reasonInput = document.getElementById("stop-reason-input");

  document.getElementById("refresh-btn").addEventListener("click", fetchSnapshot);
  document.getElementById("auto-refresh").addEventListener("change", updatePolling);
  document.getElementById("errors-only").addEventListener("change", () => {
    if (lastSnapshot) renderAudit(lastSnapshot.auditEntries);
  });
  document.getElementById("reset-agent-filter").addEventListener("click", () => {
    selectedAgentId = null;
    if (lastSnapshot) {
      renderAgents(lastSnapshot.agents);
      renderAudit(lastSnapshot.auditEntries);
    }
  });

  document.getElementById("emergency-stop-btn").addEventListener("click", () => {
    reasonInput.value = "";
    dialog.showModal();
  });

  dialog.addEventListener("close", async () => {
    const choice = dialog.returnValue;
    dialog.returnValue = "";
    if (choice !== "stop-project" && choice !== "stop-all") return;
    const projectId = choice === "stop-all" ? "__all__" : activeProjectId;
    const reason = reasonInput.value.trim() || "Stopped by operator via Mission Control.";
    try {
      await sendControlAction("/api/emergency-stop", { projectId, reason });
    } catch (err) {
      const banner = document.getElementById("alert-banner");
      banner.hidden = false;
      banner.textContent = `Durdurma komutu başarısız (${err.message}).`;
    }
  });

  document.getElementById("clear-stop-btn").addEventListener("click", async () => {
    try {
      await sendControlAction("/api/clear-stop", { projectId: activeProjectId });
    } catch (err) {
      const banner = document.getElementById("alert-banner");
      banner.hidden = false;
      banner.textContent = `Durdurma kaldırılamadı (${err.message}).`;
    }
  });

  const approveDialog = document.getElementById("approve-publish-dialog");
  approveDialog.addEventListener("close", async () => {
    const choice = approveDialog.returnValue;
    approveDialog.returnValue = "";
    if (choice !== "confirm-approve" || !pendingApproveItemId) return;

    const platforms = [];
    if (document.getElementById("pub-plat-youtube").checked) platforms.push("youtube");
    if (document.getElementById("pub-plat-tiktok").checked) platforms.push("tiktok");
    if (document.getElementById("pub-plat-instagram").checked) platforms.push("instagram");
    const dryRun = Boolean(document.getElementById("pub-dry-run").checked);
    const itemId = pendingApproveItemId;
    pendingApproveItemId = null;

    if (platforms.length === 0) return;
    try {
      await sendControlAction("/api/staging/approve", {
        projectId: activeProjectId,
        itemId,
        platforms,
        dryRun,
      });
    } catch (err) {
      const banner = document.getElementById("alert-banner");
      banner.hidden = false;
      banner.textContent = `Yayın onayı gönderilemedi (${err.message}).`;
    }
  });

  fetchSnapshot();
  updatePolling();
});
