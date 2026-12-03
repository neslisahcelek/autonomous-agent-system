"use strict";

/* Autonomous Mission Control v2 — Mobile-First Summary ("Hap Bilgi") + Native Modal Details
 * Uses strictly document.createElement + textContent (zero raw HTML injection sinks)
 * so require-trusted-types-for 'script' is satisfied natively.
 */

const POLL_INTERVAL_MS = 3000;
let pollTimer = null;
let lastSnapshot = null;
let activeProjectId = null;
let selectedAgentId = null;
let auditErrorsOnly = false;
let lastStagingSignature = null;
let pendingApproveItemId = null;
let openDetailContext = null; // { type: "agent" | "tasks" | "telemetry" | "audit" | "notes", conversationId?: string }
let lastDetailSignature = null;
const lastSectionSigs = { tabs: null, otherAgents: null, agents: null, hub: null, studioScripts: null, studioSamples: null };
let studioHfInitialized = false;
let lastStudioJobStatus = "";
let studioActionNotice = "";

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

function statusLabelTr(raw) {
  const low = String(raw || "unknown").toLowerCase();
  if (low === "active") return "AKTİF";
  if (low === "idle") return "BEKLEMEDE";
  if (low === "stopped") return "DURDURULDU";
  if (low === "tripped") return "KESİLDİ";
  if (low === "passed" || low === "pass") return "GEÇTİ";
  if (low === "in_progress") return "ÇALIŞIYOR";
  if (low === "pending") return "BEKLİYOR";
  if (low === "done") return "TAMAM";
  if (low === "failed" || low === "fail") return "BAŞARISIZ";
  if (low === "error") return "HATA";
  if (low === "ok") return "TAMAM";
  return String(raw || "bilinmiyor");
}

function statusBadge(value, useTurkishLabel = false) {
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
  return el("span", cls, useTurkishLabel ? statusLabelTr(raw) : raw);
}

function formatTime(isoStr) {
  if (!isoStr) return "—";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleTimeString("tr-TR", { hour12: false });
}

function formatRelativeSeconds(epochSec) {
  const ts = Number(epochSec || 0);
  if (!Number.isFinite(ts) || ts <= 0) return "zaman yok";
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diff < 15) return "az önce";
  if (diff < 60) return `${diff} sn önce`;
  const mins = Math.floor(diff / 60);
  if (mins < 60) return `${mins} dk önce`;
  const hrs = Math.floor(mins / 60);
  return `${hrs} sa önce`;
}

function formatDurationSeconds(startEpochSec) {
  const ts = Number(startEpochSec || 0);
  if (!Number.isFinite(ts) || ts <= 0) return "";
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  const mins = Math.floor(diff / 60);
  const secs = diff % 60;
  return mins > 0 ? `${mins} dk ${secs} sn` : `${secs} sn`;
}

function roleLabelTr(role) {
  const r = String(role || "primary").toLowerCase();
  if (r === "primary") return "Birincil Ajan";
  if (r === "subagent" || r === "readonly_subagent") return "Alt-Ajan";
  return role;
}

function sourceLabelTr(src) {
  if (src === "hooks+runtime") return "Canlı + Kanca";
  if (src === "runtime") return "Canlı Oturum";
  return "Kanca";
}

function stepIcon(status) {
  const low = String(status || "pending").toLowerCase();
  if (low === "done") return "✓";
  if (low === "in_progress") return "▶";
  if (low === "failed") return "✕";
  if (low === "skipped") return "–";
  return "○";
}

function agentHeadline(agent) {
  const status = String(agent.status || "idle").toLowerCase();
  const activeTasks = Array.isArray(agent.activeTasks) ? agent.activeTasks : [];
  if (status === "active") {
    let text = agent.currentFocus || "";
    if (!text && activeTasks.length > 0) {
      text = activeTasks[0].description || `Arka plan görevi: ${activeTasks[0].taskId || "task"}`;
    }
    if (!text) text = agent.lastSummary || agent.lastAssistantSummary || "";
    if (!text && agent.lastTool && agent.lastTool !== "—") text = `Araç çalışıyor: ${agent.lastTool}`;
    return {
      tag: "Şu An",
      tagClass: "pill-state-tag is-live",
      text: text || "Aktif işlem yürütülüyor",
    };
  }
  const tag = status === "stopped" ? "Durduruldu" : (status === "tripped" ? "Kesildi" : "En Son");
  const tagClass = (status === "stopped" || status === "tripped") ? "pill-state-tag is-err" : "pill-state-tag";
  let text = agent.lastAssistantSummary || agent.currentFocus || agent.lastSummary || "";
  if (!text && agent.lastTool && agent.lastTool !== "—") text = `Son araç: ${agent.lastTool}`;
  return {
    tag,
    tagClass,
    text: text || "Oturum beklemede",
  };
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
    if (proj.activeAgentsCount > 0) {
      btn.appendChild(el("span", "tab-count", String(proj.activeAgentsCount)));
    }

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

function renderOtherAgents(otherAgents) {
  const list = Array.isArray(otherAgents) ? otherAgents : [];
  const sig = JSON.stringify(list);
  if (sig === lastSectionSigs.otherAgents) return;
  lastSectionSigs.otherAgents = sig;

  const bar = document.getElementById("other-agents-bar");
  const wrap = document.getElementById("other-agents-list");
  clearNode(wrap);

  if (list.length === 0) {
    bar.hidden = true;
    return;
  }
  bar.hidden = false;

  for (const oa of list) {
    const targetName = oa.matchedProjectName || oa.matchedWorkspaceLabel || "Diğer Proje";
    const focusText = oa.currentFocus || oa.lastSummary || oa.lastTool || "çalışıyor";
    if (oa.matchedProjectId) {
      const btn = el("button", "other-agent-pill other-agent-btn");
      btn.type = "button";
      const left = el("span", "other-agent-text");
      left.appendChild(el("strong", "", targetName));
      left.appendChild(el("span", "other-agent-sep", " · "));
      left.appendChild(el("span", "other-agent-focus-inline", focusText));
      btn.appendChild(left);
      btn.appendChild(el("span", "tile-chevron", "Geç ›"));
      btn.addEventListener("click", () => {
        activeProjectId = oa.matchedProjectId;
        selectedAgentId = null;
        fetchSnapshot();
      });
      wrap.appendChild(btn);
    } else {
      const item = el("div", "other-agent-pill");
      const left = el("span", "other-agent-text");
      left.appendChild(el("strong", "", targetName));
      left.appendChild(el("span", "other-agent-sep", " · "));
      left.appendChild(el("span", "other-agent-focus-inline", focusText));
      item.appendChild(left);
      wrap.appendChild(item);
    }
  }
}

function populateAgentPillCard(card, agent) {
  const convId = String(agent.conversationId || "default");
  const shortId = convId.slice(0, 8);
  const isActive = agent.status === "active";

  card.className = isActive ? "agent-pill-card agent-pill-active" : "agent-pill-card";
  card.dataset.convId = convId;

  clearNode(card);

  // Row 1: status badge, role + short ID, relative time + chevron
  const head = el("span", "pill-head");
  const titleGroup = el("span", "pill-title-group");
  titleGroup.appendChild(statusBadge(agent.status || "idle", true));
  titleGroup.appendChild(el("strong", "pill-role", roleLabelTr(agent.role)));
  titleGroup.appendChild(el("span", "mono-muted", shortId));
  head.appendChild(titleGroup);

  const rightMeta = el("span", "pill-right-meta");
  rightMeta.appendChild(el("span", "mono-muted", formatRelativeSeconds(agent.updatedAt)));
  rightMeta.appendChild(el("span", "tile-chevron", "Detay ›"));
  head.appendChild(rightMeta);
  card.appendChild(head);

  // Row 2: Bite-sized "what is happening now / what happened last"
  const headline = agentHeadline(agent);
  const headlineRow = el("span", "pill-headline");
  headlineRow.appendChild(el("span", headline.tagClass, headline.tag));
  headlineRow.appendChild(el("span", "pill-headline-text", headline.text));
  card.appendChild(headlineRow);

  // Row 3: Compact hap chips (active tasks, step progress, subagents, last tool)
  const chips = el("span", "pill-chips");
  const activeTasks = Array.isArray(agent.activeTasks) ? agent.activeTasks : [];
  const steps = Array.isArray(agent.steps) ? agent.steps : [];
  const subs = Array.isArray(agent.subagents) ? agent.subagents : [];

  if (activeTasks.length > 0) {
    chips.appendChild(el("span", "hap-chip hap-chip-live", `⚡ ${activeTasks.length} arka plan görevi`));
  }
  if (steps.length > 0) {
    const doneSteps = steps.filter((s) => String(s.status || "").toLowerCase() === "done").length;
    const curStep = steps.find((s) => String(s.status || "").toLowerCase() === "in_progress");
    const stepText = curStep
      ? `▶ Adım ${doneSteps + 1}/${steps.length}: ${curStep.title}`
      : `✓ ${doneSteps}/${steps.length} adım`;
    chips.appendChild(el("span", "hap-chip", stepText));
  }
  if (subs.length > 0) {
    const activeSubs = subs.filter((s) => s.status === "active").length;
    chips.appendChild(
      el("span", "hap-chip", activeSubs > 0 ? `🤖 ${activeSubs} aktif alt-ajan` : `🤖 ${subs.length} alt-ajan`)
    );
  }
  if (agent.lastTool && agent.lastTool !== "—" && activeTasks.length === 0) {
    chips.appendChild(el("span", "hap-chip hap-chip-mono", `Son araç: ${agent.lastTool}`));
  }
  if (selectedAgentId === convId) {
    chips.appendChild(el("span", "hap-chip hap-chip-accent", "Audit Filtreli"));
  }

  if (chips.childNodes.length > 0) {
    card.appendChild(chips);
  }
}

function renderAgents(agents) {
  const list = Array.isArray(agents) ? agents : [];
  const sig = JSON.stringify({ list, selectedAgentId });
  if (sig === lastSectionSigs.agents) return;
  lastSectionSigs.agents = sig;

  const container = document.getElementById("agents-list");
  const empty = document.getElementById("agents-empty");
  const countEl = document.getElementById("agents-count");
  const resetBtn = document.getElementById("reset-agent-filter");

  const activeCount = list.filter((a) => a.status === "active").length;
  countEl.textContent = activeCount > 0 ? `${activeCount} aktif / ${list.length}` : `${list.length} oturum`;
  countEl.className = activeCount > 0 ? "badge badge-ok" : "badge badge-neutral";
  resetBtn.hidden = !selectedAgentId;

  if (list.length === 0) {
    clearNode(container);
    empty.hidden = false;
    return;
  }
  empty.hidden = true;

  const existingById = new Map();
  for (const child of Array.from(container.children)) {
    if (child.dataset && child.dataset.convId) {
      existingById.set(child.dataset.convId, child);
    }
  }

  const seenIds = new Set();
  list.forEach((agent, index) => {
    const convId = String(agent.conversationId || "default");
    seenIds.add(convId);
    let card = existingById.get(convId);
    if (!card) {
      card = document.createElement("button");
      card.type = "button";
      card.dataset.convId = convId;
      card.addEventListener("click", () => {
        openDetailDialog({ type: "agent", conversationId: convId });
      });
    }
    const cardSig = JSON.stringify({ agent, selected: selectedAgentId === convId });
    if (card.dataset.sig !== cardSig) {
      card.dataset.sig = cardSig;
      populateAgentPillCard(card, agent);
    }
    const atIndex = container.children[index];
    if (atIndex !== card) {
      container.insertBefore(card, atIndex || null);
    }
  });

  for (const [cid, node] of existingById.entries()) {
    if (!seenIds.has(cid)) {
      node.remove();
    }
  }
}

function renderSummaryHub(data) {
  const sig = JSON.stringify({
    taskState: data.taskState,
    telemetry: data.telemetry,
    emergencyStop: data.emergencyStop,
    auditCount: (data.auditEntries || []).length,
    latestAudit: (data.auditEntries || [])[0] || null,
    selectedAgentId,
    decisionsCount: (data.decisions || []).length,
    latestDecision: (data.decisions || [])[0] || null,
    papercutsCount: (data.papercuts || []).length,
    progressTail: data.progressTail ? data.progressTail.slice(-200) : "",
  });
  if (sig === lastSectionSigs.hub) return;
  lastSectionSigs.hub = sig;

  // 1. Tasks tile
  const ts = data.taskState;
  const tasksVal = document.getElementById("tile-tasks-value");
  const tasksSub = document.getElementById("tile-tasks-sub");
  const progressFill = document.getElementById("tile-progress-fill");
  if (!ts) {
    tasksVal.textContent = "Plan yok";
    tasksSub.textContent = "task_state.json bulunamadı";
    progressFill.style.inlineSize = "0%";
  } else {
    const tasks = Array.isArray(ts.tasks) ? ts.tasks : [];
    const passed = tasks.filter((t) => String(t.status || "").toLowerCase() === "passed").length;
    const pct = tasks.length > 0 ? Math.round((passed / tasks.length) * 100) : 0;
    const current = tasks.find((t) => String(t.status || "").toLowerCase() !== "passed");
    tasksVal.textContent = tasks.length > 0 ? `${passed} / ${tasks.length} (%${pct})` : "0 görev";
    progressFill.style.inlineSize = `${pct}%`;
    tasksSub.textContent = current
      ? `${current.id || ""}: ${current.title || ts.goal || "Devam ediyor"}`.replace(/^:\s*/, "")
      : (ts.goal || "Tüm görevler tamamlandı");
  }

  // 2. Telemetry tile
  const tel = data.telemetry || {};
  const stopInfo = data.emergencyStop || {};
  const telVal = document.getElementById("tile-telemetry-value");
  const telSub = document.getElementById("tile-telemetry-sub");
  const errCount = tel.consecutiveErrors ?? 0;
  const maxErr = tel.maxConsecutiveErrors ?? 4;
  const callsMin = tel.callsLastMinute ?? 0;
  const maxCalls = tel.maxCallsPerMinute ?? 30;
  if (stopInfo.active) {
    telVal.textContent = "Acil Durduruldu";
    telVal.className = "tile-value text-err";
  } else if (tel.tripped) {
    telVal.textContent = "Devre Kesildi";
    telVal.className = "tile-value text-err";
  } else if (errCount > 0) {
    telVal.textContent = `Dikkat (${errCount} hata)`;
    telVal.className = "tile-value text-warn";
  } else {
    telVal.textContent = tel.headVerified ? "Güvenli · PASS" : "Güvenli";
    telVal.className = "tile-value text-ok";
  }
  const noProg = tel.noProgressIterations ?? 0;
  const maxNoProg = tel.maxNoProgressIterations ?? 5;
  telSub.textContent = `Hata: ${errCount}/${maxErr} · Hız: ${callsMin}/${maxCalls} · İlerlemesiz: ${noProg}/${maxNoProg}`;

  // 3. Audit tile
  const auditList = Array.isArray(data.auditEntries) ? data.auditEntries : [];
  const scopedAudit = selectedAgentId
    ? auditList.filter((e) => e.conversationId === selectedAgentId)
    : auditList;
  const auditErrors = scopedAudit.filter((e) => e.exitStatus === "error").length;
  const auditVal = document.getElementById("tile-audit-value");
  const auditSub = document.getElementById("tile-audit-sub");
  auditVal.textContent = auditErrors > 0
    ? `${scopedAudit.length} kayıt (${auditErrors} hata)`
    : `${scopedAudit.length} kayıt`;
  auditVal.className = auditErrors > 0 ? "tile-value text-warn" : "tile-value";
  if (scopedAudit.length > 0) {
    const latest = scopedAudit[0];
    const t = formatTime(latest.timestamp);
    auditSub.textContent = `${t} · ${latest.toolName || "—"}: ${latest.error || latest.summary || "ok"}`;
  } else {
    auditSub.textContent = selectedAgentId ? "Seçili ajan için kayıt yok" : "Henüz kayıt yok";
  }

  // 4. Decisions & Notes tile
  const decisions = Array.isArray(data.decisions) ? data.decisions : [];
  const papercuts = Array.isArray(data.papercuts) ? data.papercuts : [];
  const notesVal = document.getElementById("tile-notes-value");
  const notesSub = document.getElementById("tile-notes-sub");
  notesVal.textContent = papercuts.length > 0
    ? `${decisions.length} karar · ${papercuts.length} papercut`
    : `${decisions.length} karar`;
  if (papercuts.length > 0) {
    const lastPc = papercuts[0];
    notesSub.textContent = `Papercut (${lastPc.skill || "genel"}): ${lastPc.symptom || lastPc.suggested_fix || ""}`;
  } else if (decisions.length > 0) {
    const lastDec = decisions[decisions.length - 1];
    notesSub.textContent = `${lastDec.id || "Karar"}: ${lastDec.topic || lastDec.decision || ""}`;
  } else if (data.progressTail) {
    const lines = data.progressTail.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    notesSub.textContent = lines.length > 0 ? lines[lines.length - 1] : "PROGRESS / HANDOFF";
  } else {
    notesSub.textContent = "Henüz karar veya not yok";
  }

  // 5. Git & Diff tile
  const git = data.gitSummary || {};
  const gitVal = document.getElementById("tile-git-value");
  const gitSub = document.getElementById("tile-git-sub");
  if (gitVal && gitSub) {
    const changed = Array.isArray(git.changedFiles) ? git.changedFiles : [];
    const commits = Array.isArray(git.recentCommits) ? git.recentCommits : [];
    if (git.available) {
      gitVal.textContent = git.branch || "HEAD";
      gitVal.className = git.branch === "develop" ? "tile-value text-ok" : "tile-value";
      gitSub.textContent = `${changed.length} dosya değişikliği · ${commits.length} son commit`;
    } else {
      gitVal.textContent = "Git yok";
      gitVal.className = "tile-value";
      gitSub.textContent = "Bu klasörde .git bulunamadı";
    }
  }

  // 6. Skill Candidates tile
  const skills = data.skillCandidates || {};
  const skillsVal = document.getElementById("tile-skills-value");
  const skillsSub = document.getElementById("tile-skills-sub");
  if (skillsVal && skillsSub) {
    const pCount = skills.pendingCount ?? 0;
    const sCount = skills.skippedCount ?? 0;
    skillsVal.textContent = `${pCount} aday`;
    skillsVal.className = pCount > 0 ? "tile-value text-warn" : "tile-value";
    skillsSub.textContent = pCount > 0
      ? `İnceleme bekliyor (${sCount} yoksayıldı)`
      : (sCount > 0 ? `Aktif aday yok (${sCount} yoksayıldı)` : "Tekrar eden hata yok");
  }

  // 7. Quota & Autonomous Runner tile
  const runner = data.runnerState || {};
  const quotaVal = document.getElementById("tile-quota-value");
  const quotaSub = document.getElementById("tile-quota-sub");
  if (quotaVal && quotaSub) {
    if (runner.waitingQuota) {
      const rem = runner.quotaRemainingSeconds ?? 0;
      quotaVal.textContent = rem > 0 ? `Kota (${rem} sn)` : "Kota Bekleniyor";
      quotaVal.className = "tile-value text-warn";
      quotaSub.textContent = `Deneme #${runner.quotaRetryCount || 1} · Otomatik devam edecek`;
    } else if (runner.status === "running") {
      quotaVal.textContent = "Otonom Çalışıyor";
      quotaVal.className = "tile-value text-ok";
      quotaSub.textContent = runner.currentTaskTitle || runner.currentTaskId || "Görev yürütülüyor";
    } else if (runner.status === "completed") {
      quotaVal.textContent = `Tamamlandı (${runner.completedRuns || 0})`;
      quotaVal.className = "tile-value text-ok";
      quotaSub.textContent = "Tüm kuyruk görevleri bitti";
    } else if (runner.status === "failed" || runner.status === "quota_exhausted") {
      quotaVal.textContent = runner.status === "quota_exhausted" ? "Kota Tükendi" : "Koşucu Durdu";
      quotaVal.className = "tile-value text-err";
      quotaSub.textContent = runner.lastError || "Detay için dokun";
    } else {
      quotaVal.textContent = "Hazır";
      quotaVal.className = "tile-value";
      quotaSub.textContent = "Kota sorunu yok";
    }
  }
}

function buildAgentDetailContent(agent, auditEntries) {
  const frag = document.createDocumentFragment();
  const convId = String(agent.conversationId || "default");
  const isActive = agent.status === "active";
  const headline = agentHeadline(agent);

  // 1. Current / Last Status highlight
  const focusSec = el("section", "detail-section");
  focusSec.appendChild(el("h2", "detail-section-title", isActive ? "Şu An Ne Yapıyor?" : "En Son Ne Oldu?"));
  const focusBox = el("div", isActive ? "agent-focus-box is-active" : "agent-focus-box");
  focusBox.appendChild(el("p", "agent-focus-text", headline.text));
  focusSec.appendChild(focusBox);

  if (agent.lastAssistantSummary && agent.lastAssistantSummary !== headline.text) {
    const noteRow = el("div", "detail-kv");
    noteRow.appendChild(el("span", "detail-kv-label", "Son Ajan Notu"));
    noteRow.appendChild(el("span", "detail-kv-val", agent.lastAssistantSummary));
    focusSec.appendChild(noteRow);
  }
  if (agent.lastUserInput) {
    const reqRow = el("div", "detail-kv");
    reqRow.appendChild(el("span", "detail-kv-label", "Kullanıcı İsteği"));
    reqRow.appendChild(el("span", "detail-kv-val muted-row", agent.lastUserInput));
    focusSec.appendChild(reqRow);
  }
  frag.appendChild(focusSec);

  // 2. Running Background Tasks
  const activeTasks = Array.isArray(agent.activeTasks) ? agent.activeTasks : [];
  if (activeTasks.length > 0) {
    const tSec = el("section", "detail-section");
    tSec.appendChild(el("h2", "detail-section-title", `Çalışan Arka Plan Görevleri (${activeTasks.length})`));
    const tasksBox = el("div", "agent-tasks-box");
    for (const task of activeTasks) {
      const taskItem = el("div", "agent-task-item");
      const dur = formatDurationSeconds(task.startedAt);
      const taskHead = el("div", "agent-task-head");
      taskHead.appendChild(el("span", "badge badge-ok", "ÇALIŞIYOR"));
      taskHead.appendChild(el("strong", "mono-muted", `${task.taskId || "task"}${dur ? ` · ${dur}` : ""}`));
      taskItem.appendChild(taskHead);
      if (task.description) {
        taskItem.appendChild(el("div", "agent-task-desc", task.description));
      }
      if (task.logTail) {
        taskItem.appendChild(el("pre", "task-log-tail", task.logTail));
      }
      tasksBox.appendChild(taskItem);
    }
    tSec.appendChild(tasksBox);
    frag.appendChild(tSec);
  }

  // 3. Steps checklist
  const steps = Array.isArray(agent.steps) ? agent.steps : [];
  if (steps.length > 0) {
    const doneSteps = steps.filter((s) => String(s.status || "").toLowerCase() === "done").length;
    const sSec = el("section", "detail-section");
    sSec.appendChild(el("h2", "detail-section-title", `Adım İlerlemesi (${doneSteps} / ${steps.length})`));
    const ul = el("ul", "agent-steps-list");
    for (const st of steps) {
      const stStatus = String(st.status || "pending").toLowerCase();
      const li = el("li", `agent-step-item step-${stStatus}`);
      li.appendChild(el("span", "step-icon", stepIcon(stStatus)));
      li.appendChild(el("span", "step-title", st.title || "—"));
      ul.appendChild(li);
    }
    sSec.appendChild(ul);
    frag.appendChild(sSec);
  }

  // 4. Subagents
  const subs = Array.isArray(agent.subagents) ? agent.subagents : [];
  if (subs.length > 0) {
    const subSec = el("section", "detail-section");
    subSec.appendChild(el("h2", "detail-section-title", `Alt-Ajanlar (${subs.length})`));
    const subsList = el("div", "subagents-stack");
    for (const sub of subs) {
      const sRow = el("div", "subagent-row");
      const sTop = el("div", "subagent-top");
      sTop.appendChild(statusBadge(sub.status || (sub.state === "SUBAGENT_STATE_ALIVE" ? "idle" : "done"), true));
      sTop.appendChild(el("strong", "", sub.role || "subagent"));
      sTop.appendChild(el("span", "mono-muted", `${sub.typeName || "sub"} · ${String(sub.conversationId || "").slice(0, 8)}`));
      if (sub.updatedAt) {
        sTop.appendChild(el("span", "mono-muted", ` · ${formatRelativeSeconds(sub.updatedAt)}`));
      }
      sRow.appendChild(sTop);
      const sDetail = sub.currentFocus || sub.lastSummary || (sub.lastTool && sub.lastTool !== "—" ? `Son araç: ${sub.lastTool}` : "");
      if (sDetail) {
        sRow.appendChild(el("div", "subagent-detail", sDetail));
      }
      subsList.appendChild(sRow);
    }
    subSec.appendChild(subsList);
    frag.appendChild(subSec);
  }

  // 5. Recent tools
  const recentTools = Array.isArray(agent.recentTools) ? agent.recentTools : [];
  if (recentTools.length > 0) {
    const rtSec = el("section", "detail-section");
    rtSec.appendChild(el("h2", "detail-section-title", `Son Araç Çağrıları (${recentTools.length})`));
    const toolsList = el("ul", "recent-tools-list");
    for (const rt of recentTools) {
      const li = el("li", "recent-tool-item");
      li.appendChild(el("span", "mono-muted", formatTime(rt.timestamp)));
      li.appendChild(el("code", "tool-name-chip", rt.toolName || "tool"));
      li.appendChild(el("span", "tool-summary-text", rt.summary || "—"));
      toolsList.appendChild(li);
    }
    rtSec.appendChild(toolsList);
    frag.appendChild(rtSec);
  }

  // 6. Stats & Audit link
  const footSec = el("section", "detail-section detail-meta-foot");
  const statsParts = [];
  if (agent.stepCount > 0) statsParts.push(`Adım: ${agent.stepCount}`);
  statsParts.push(`Araç: ${agent.totalCalls ?? 0}`);
  if (agent.source !== "runtime") {
    statsParts.push(`Hız: ${agent.callsLastMinute ?? 0}/dk`);
    statsParts.push(`Hata: ${agent.consecutiveErrors ?? 0}`);
  }
  footSec.appendChild(el("span", "mono-muted", statsParts.join(" · ")));

  const auditList = Array.isArray(auditEntries) ? auditEntries : [];
  if (auditList.some((e) => e.conversationId === convId)) {
    const auditBtn = el("button", "btn btn-small", "Bu Ajanın Audit Logunu Gör");
    auditBtn.type = "button";
    auditBtn.addEventListener("click", () => {
      selectedAgentId = convId;
      if (lastSnapshot) {
        renderAgents(lastSnapshot.agents);
        renderSummaryHub(lastSnapshot);
      }
      openDetailDialog({ type: "audit" });
    });
    footSec.appendChild(auditBtn);
  }
  frag.appendChild(footSec);

  return frag;
}

function buildTasksDetailContent(data) {
  const frag = document.createDocumentFragment();
  const ts = data.taskState;
  if (!ts) {
    frag.appendChild(el("p", "empty-card", "Bu proje için tanımlı .agent-state/task_state.json dosyası bulunmuyor."));
    return frag;
  }

  const goalSec = el("section", "detail-section");
  goalSec.appendChild(el("h2", "detail-section-title", "Proje Hedefi"));
  goalSec.appendChild(el("p", "goal-text", ts.goal || "(Hedef belirtilmemiş)"));

  const tasks = Array.isArray(ts.tasks) ? ts.tasks : [];
  const passed = tasks.filter((t) => String(t.status || "").toLowerCase() === "passed").length;
  const pct = tasks.length > 0 ? Math.round((passed / tasks.length) * 100) : 0;

  const track = el("div", "progress-track");
  track.setAttribute("role", "progressbar");
  track.setAttribute("aria-valuemin", "0");
  track.setAttribute("aria-valuemax", "100");
  track.setAttribute("aria-valuenow", String(pct));
  const fill = el("div", "progress-fill");
  fill.style.inlineSize = `${pct}%`;
  track.appendChild(fill);
  goalSec.appendChild(track);
  goalSec.appendChild(el("p", "mono-muted", `${passed} / ${tasks.length} görev tamamlandı (%${pct})`));

  const constraints = Array.isArray(ts.non_negotiable_constraints) ? ts.non_negotiable_constraints : [];
  if (constraints.length > 0) {
    const cTitle = el("h3", "", "Değişmez Kısıtlar");
    cTitle.className = "detail-subhead";
    goalSec.appendChild(cTitle);
    const ul = el("ul", "chip-list");
    for (const item of constraints) {
      ul.appendChild(el("li", "", item));
    }
    goalSec.appendChild(ul);
  }
  frag.appendChild(goalSec);

  const listSec = el("section", "detail-section");
  listSec.appendChild(el("h2", "detail-section-title", `Görev Listesi (${tasks.length})`));
  if (tasks.length === 0) {
    listSec.appendChild(el("p", "empty-card", "Henüz görev tanımlanmamış."));
  } else {
    const stack = el("div", "detail-cards-stack");
    for (const task of tasks) {
      const row = el("article", "detail-item-card");
      const top = el("div", "detail-item-top");
      const left = el("div", "detail-item-badges");
      left.appendChild(el("code", "tool-name-chip", task.id || "—"));
      left.appendChild(statusBadge(task.status || "pending", true));
      left.appendChild(statusBadge(task.last_verdict || "INCONCLUSIVE"));
      top.appendChild(left);
      top.appendChild(el("span", "mono-muted", `Deneme: ${task.attempts ?? 0}/${task.max_attempts ?? 3}`));
      row.appendChild(top);
      row.appendChild(el("div", "detail-item-title", task.title || "—"));
      if (task.verification_cmd) {
        row.appendChild(el("code", "detail-item-code", task.verification_cmd));
      }
      stack.appendChild(row);
    }
    listSec.appendChild(stack);
  }
  frag.appendChild(listSec);
  return frag;
}

function buildTelemetryDetailContent(data) {
  const frag = document.createDocumentFragment();
  const tel = data.telemetry || {};
  const stopInfo = data.emergencyStop || {};

  if (stopInfo.active || tel.tripped) {
    const warn = el("div", "alert-banner");
    warn.textContent = stopInfo.active
      ? `Acil Durdurma Aktif: ${stopInfo.reason || "Operatör tarafından durduruldu."}`
      : `Devre Kesici Tetiklendi: ${tel.tripReason || "İnsan incelemesi gerekiyor."}`;
    frag.appendChild(warn);
  }

  const kpiSec = el("section", "detail-section");
  kpiSec.appendChild(el("h2", "detail-section-title", "Zero-Trust Devre Kesici Sayaçları"));
  const grid = el("div", "kpi-grid");

  const makeKpi = (label, value, sub) => {
    const card = el("article", "kpi-card-inline");
    card.appendChild(el("span", "kpi-label", label));
    card.appendChild(el("strong", "kpi-value", value));
    card.appendChild(el("span", "kpi-sub", sub));
    return card;
  };

  const mins = Math.floor((tel.elapsedSeconds ?? 0) / 60);
  const maxMins = Math.floor((tel.maxWallClockSeconds ?? 1200) / 60);

  grid.appendChild(makeKpi("Çağrı Hızı (60 sn)", `${tel.callsLastMinute ?? 0} / ${tel.maxCallsPerMinute ?? 30}`, "Hız koruyucusu"));
  grid.appendChild(makeKpi("Ardışık Hata", `${tel.consecutiveErrors ?? 0} / ${tel.maxConsecutiveErrors ?? 4}`, "Kısır döngü eşiği"));
  grid.appendChild(makeKpi("Tekrarlanan Yazma", `${tel.duplicateReplayCount ?? 0} / ${tel.maxDuplicateMutatingReplays ?? 3}`, "Aynı Git HEAD"));
  grid.appendChild(makeKpi("HEAD Doğrulaması", tel.headVerified ? "DOĞRULANDI" : "BEKLENİYOR", `Süre: ${mins} / ${maxMins} dk`));

  kpiSec.appendChild(grid);
  frag.appendChild(kpiSec);

  const envSec = el("section", "detail-section");
  envSec.appendChild(el("h2", "detail-section-title", "Çalışma Alanı Bilgisi"));
  const addKv = (k, v) => {
    const r = el("div", "detail-kv");
    r.appendChild(el("span", "detail-kv-label", k));
    r.appendChild(el("code", "detail-kv-val", v || "—"));
    envSec.appendChild(r);
  };
  addKv("Proje", data.projectName || "—");
  addKv("Git HEAD", String(data.gitHeadSha || "NO_GIT").slice(0, 12));
  addKv("Dizin", data.projectPath || "—");
  addKv("Telemetri", data.runtimeTelemetryEnabled ? "Canlı Antigravity oturumları + kanca" : "Yalnızca kanca (.autonomous-state)");
  frag.appendChild(envSec);

  return frag;
}

function renderAuditItemsInto(container, data) {
  clearNode(container);
  const entries = Array.isArray(data.auditEntries) ? data.auditEntries : [];
  let activeList = selectedAgentId
    ? entries.filter((e) => e.conversationId === selectedAgentId)
    : entries;
  const filtered = auditErrorsOnly ? activeList.filter((e) => e.exitStatus === "error") : activeList;

  if (filtered.length === 0) {
    container.appendChild(
      el(
        "p",
        "empty-card",
        "Eşleşen audit kaydı yok. Kanca denetimi için projede autonomous-core kancalarının etkin olduğundan emin olun."
      )
    );
    return;
  }

  const stack = el("div", "detail-cards-stack");
  for (const entry of filtered) {
    const row = el("article", "detail-item-card");
    const top = el("div", "detail-item-top");
    const left = el("div", "detail-item-badges");
    left.appendChild(el("span", "mono-muted", formatTime(entry.timestamp)));
    left.appendChild(el("code", "tool-name-chip", entry.toolName || "—"));
    if (entry.activeSkill) {
      left.appendChild(el("span", "badge badge-neutral", entry.activeSkill));
    }
    left.appendChild(statusBadge(entry.exitStatus || "ok", true));
    top.appendChild(left);
    const shortConv = String(entry.conversationId || "default").slice(0, 6);
    const sha = String(entry.gitHeadSha || "NO_GIT").slice(0, 8);
    top.appendChild(el("span", "mono-muted", `${entry.agentRole || "primary"} (${shortConv}) · ${sha}`));
    row.appendChild(top);
    const detail = entry.error ? `${entry.summary} | HATA: ${entry.error}` : (entry.summary || "—");
    row.appendChild(el("code", "detail-item-code", detail));
    stack.appendChild(row);
  }
  container.appendChild(stack);
}

function buildAuditDetailContent(data) {
  const frag = document.createDocumentFragment();
  const controls = el("div", "detail-filter-bar");

  const toggleLabel = el("label", "toggle-label");
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.id = "detail-errors-only";
  cb.checked = auditErrorsOnly;
  toggleLabel.appendChild(cb);
  toggleLabel.appendChild(el("span", "", "Yalnızca hatalar"));
  controls.appendChild(toggleLabel);

  if (selectedAgentId) {
    controls.appendChild(el("span", "badge badge-neutral", `Ajan: ${selectedAgentId.slice(0, 8)}`));
    const clearBtn = el("button", "btn btn-small", "Tümünü Göster");
    clearBtn.type = "button";
    clearBtn.addEventListener("click", () => {
      selectedAgentId = null;
      if (lastSnapshot) {
        renderAgents(lastSnapshot.agents);
        renderSummaryHub(lastSnapshot);
        renderDetailDialogBody(lastSnapshot, true);
      }
    });
    controls.appendChild(clearBtn);
  }
  frag.appendChild(controls);

  const listWrap = el("div", "");
  listWrap.id = "detail-audit-list";
  renderAuditItemsInto(listWrap, data);
  frag.appendChild(listWrap);

  cb.addEventListener("change", () => {
    auditErrorsOnly = cb.checked;
    if (lastSnapshot) {
      renderAuditItemsInto(listWrap, lastSnapshot);
    }
  });

  return frag;
}

function buildNotesDetailContent(data) {
  const frag = document.createDocumentFragment();
  const decisions = Array.isArray(data.decisions) ? data.decisions : [];

  const decSec = el("section", "detail-section");
  decSec.appendChild(el("h2", "detail-section-title", `Alınan Kararlar (${decisions.length})`));
  if (decisions.length === 0) {
    decSec.appendChild(el("p", "empty-card", "Henüz kayıtlı karar bulunmuyor (DECISIONS.md)."));
  } else {
    const stack = el("div", "detail-cards-stack");
    for (const row of decisions) {
      const card = el("article", "detail-item-card");
      const top = el("div", "detail-item-top");
      top.appendChild(el("code", "tool-name-chip", row.id || "—"));
      top.appendChild(el("strong", "", row.topic || "—"));
      card.appendChild(top);
      card.appendChild(el("div", "detail-item-title", row.decision || "—"));
      if (row.rationale) {
        card.appendChild(el("div", "muted-row", row.rationale));
      }
      stack.appendChild(card);
    }
    decSec.appendChild(stack);
  }
  frag.appendChild(decSec);

  const papercuts = Array.isArray(data.papercuts) ? data.papercuts : [];
  const pcSec = el("section", "detail-section");
  pcSec.appendChild(el("h2", "detail-section-title", `Ajan Sürtünme Kayıtları / Papercuts (${papercuts.length})`));
  if (papercuts.length === 0) {
    pcSec.appendChild(el("p", "empty-card", "Henüz kaydedilmiş papercut bulunmuyor (.agent-state/papercuts.jsonl)."));
  } else {
    const pcStack = el("div", "detail-cards-stack");
    for (const pc of papercuts) {
      const card = el("article", "detail-item-card");
      const top = el("div", "detail-item-top");
      top.appendChild(el("code", "tool-name-chip", pc.skill || "general"));
      if (pc.timestamp) top.appendChild(el("span", "mono-muted", formatTime(pc.timestamp)));
      card.appendChild(top);
      card.appendChild(el("div", "detail-item-title", pc.symptom || "—"));
      if (pc.actual) card.appendChild(el("div", "muted-row", `Gerçekleşen: ${pc.actual}`));
      if (pc.suggested_fix) card.appendChild(el("code", "detail-item-code", `Öneri: ${pc.suggested_fix}`));
      pcStack.appendChild(card);
    }
    pcSec.appendChild(pcStack);
  }
  frag.appendChild(pcSec);

  const progSec = el("section", "detail-section");
  progSec.appendChild(el("h2", "detail-section-title", "Son İlerleme Notları (PROGRESS.md)"));
  progSec.appendChild(el("pre", "code-box", data.progressTail || "Henüz PROGRESS.md kaydı yok."));
  frag.appendChild(progSec);

  const handSec = el("section", "detail-section");
  handSec.appendChild(el("h2", "detail-section-title", "Son Handoff Sözleşmesi (HANDOFF.md)"));
  handSec.appendChild(el("pre", "code-box", data.handoffRaw || "Henüz HANDOFF.md kaydı yok."));
  frag.appendChild(handSec);

  return frag;
}

function renderDetailDialogBody(data, force = false) {
  if (!openDetailContext || !data) return;
  const titleEl = document.getElementById("detail-dialog-title");
  const badgeEl = document.getElementById("detail-dialog-badge");
  const subEl = document.getElementById("detail-dialog-subtitle");
  const bodyEl = document.getElementById("detail-dialog-body");

  const ctx = openDetailContext;
  let sig = "";
  if (ctx.type === "agent") {
    const agent = (data.agents || []).find((a) => a.conversationId === ctx.conversationId);
    if (!agent) {
      titleEl.textContent = "Ajan Oturumu";
      badgeEl.hidden = true;
      subEl.hidden = true;
      clearNode(bodyEl);
      bodyEl.appendChild(el("p", "empty-card", "Bu ajan oturumu artık listede yer almıyor."));
      return;
    }
    sig = JSON.stringify({ type: "agent", agent, auditCount: (data.auditEntries || []).length });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;

    const shortId = String(agent.conversationId || "").slice(0, 8);
    titleEl.textContent = `${roleLabelTr(agent.role)} (${shortId})`;
    const stBadge = statusBadge(agent.status || "idle", true);
    badgeEl.className = stBadge.className;
    badgeEl.textContent = stBadge.textContent;
    badgeEl.hidden = false;

    const subParts = [];
    if (agent.model) subParts.push(agent.model);
    subParts.push(sourceLabelTr(agent.source));
    subParts.push(formatRelativeSeconds(agent.updatedAt));
    subEl.textContent = subParts.join(" · ");
    subEl.hidden = false;

    const prevScroll = bodyEl.scrollTop;
    clearNode(bodyEl);
    bodyEl.appendChild(buildAgentDetailContent(agent, data.auditEntries));
    bodyEl.scrollTop = prevScroll;
    return;
  }

  if (ctx.type === "tasks") {
    sig = JSON.stringify({ type: "tasks", taskState: data.taskState });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;
    titleEl.textContent = "Görev Planı & Hedef";
    badgeEl.hidden = true;
    subEl.textContent = ".agent-state/task_state.json";
    subEl.hidden = false;
    const prevScroll = bodyEl.scrollTop;
    clearNode(bodyEl);
    bodyEl.appendChild(buildTasksDetailContent(data));
    bodyEl.scrollTop = prevScroll;
    return;
  }

  if (ctx.type === "telemetry") {
    sig = JSON.stringify({ type: "telemetry", telemetry: data.telemetry, stop: data.emergencyStop, sha: data.gitHeadSha });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;
    titleEl.textContent = "Güvenlik & Devre Kesici";
    badgeEl.hidden = true;
    subEl.textContent = "Zero-Trust kanca telemetrisi";
    subEl.hidden = false;
    const prevScroll = bodyEl.scrollTop;
    clearNode(bodyEl);
    bodyEl.appendChild(buildTelemetryDetailContent(data));
    bodyEl.scrollTop = prevScroll;
    return;
  }

  if (ctx.type === "audit") {
    sig = JSON.stringify({ type: "audit", auditEntries: data.auditEntries, selectedAgentId, auditErrorsOnly });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;
    titleEl.textContent = "Güvenlik ve Araç Günlüğü";
    badgeEl.hidden = true;
    const total = (data.auditEntries || []).length;
    subEl.textContent = selectedAgentId ? `Ajan filtresi: ${selectedAgentId.slice(0, 8)}` : `${total} kayıt`;
    subEl.hidden = false;

    const existingList = document.getElementById("detail-audit-list");
    if (existingList && !force) {
      renderAuditItemsInto(existingList, data);
    } else {
      const prevScroll = bodyEl.scrollTop;
      clearNode(bodyEl);
      bodyEl.appendChild(buildAuditDetailContent(data));
      bodyEl.scrollTop = prevScroll;
    }
    return;
  }

  if (ctx.type === "notes") {
    sig = JSON.stringify({ type: "notes", decisions: data.decisions, papercuts: data.papercuts, p: data.progressTail, h: data.handoffRaw });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;
    titleEl.textContent = "Kararlar & İlerleme Notları";
    badgeEl.hidden = true;
    subEl.textContent = "DECISIONS.md · papercuts.jsonl · PROGRESS.md · HANDOFF.md";
    subEl.hidden = false;
    const prevScroll = bodyEl.scrollTop;
    clearNode(bodyEl);
    bodyEl.appendChild(buildNotesDetailContent(data));
    bodyEl.scrollTop = prevScroll;
    return;
  }

  if (ctx.type === "git") {
    sig = JSON.stringify({ type: "git", git: data.gitSummary, sha: data.gitHeadSha });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;
    const git = data.gitSummary || {};
    titleEl.textContent = "Git & Canlı Değişiklikler";
    badgeEl.hidden = !git.branch;
    if (git.branch) {
      badgeEl.className = git.branch === "develop" ? "badge badge-ok" : "badge badge-neutral";
      badgeEl.textContent = git.branch;
    }
    subEl.textContent = `HEAD: ${String(data.gitHeadSha || "NO_GIT").slice(0, 12)}`;
    subEl.hidden = false;
    const prevScroll = bodyEl.scrollTop;
    clearNode(bodyEl);
    bodyEl.appendChild(buildGitDetailContent(data));
    bodyEl.scrollTop = prevScroll;
    return;
  }

  if (ctx.type === "skills") {
    sig = JSON.stringify({ type: "skills", skills: data.skillCandidates });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;
    titleEl.textContent = "Otomatik Skill Adayları";
    badgeEl.hidden = true;
    subEl.textContent = ".agent-state/skill-candidates.json (mine_skill_candidates.py)";
    subEl.hidden = false;
    const prevScroll = bodyEl.scrollTop;
    clearNode(bodyEl);
    bodyEl.appendChild(buildSkillsDetailContent(data));
    bodyEl.scrollTop = prevScroll;
    return;
  }

  if (ctx.type === "quota") {
    sig = JSON.stringify({ type: "quota", runner: data.runnerState });
    if (!force && sig === lastDetailSignature) return;
    lastDetailSignature = sig;
    titleEl.textContent = "Kota & Otonom Koşucu";
    badgeEl.hidden = true;
    subEl.textContent = ".autonomous-state/runner_state.json · 429 / backoff durumu";
    subEl.hidden = false;
    const prevScroll = bodyEl.scrollTop;
    clearNode(bodyEl);
    bodyEl.appendChild(buildQuotaDetailContent(data));
    bodyEl.scrollTop = prevScroll;
  }
}

function buildGitDetailContent(data) {
  const frag = document.createDocumentFragment();
  const git = data.gitSummary || {};
  if (!git.available) {
    frag.appendChild(el("p", "empty-card", "Bu proje dizininde aktif bir Git deposu bulunamadı."));
    return frag;
  }
  const changed = Array.isArray(git.changedFiles) ? git.changedFiles : [];
  const commits = Array.isArray(git.recentCommits) ? git.recentCommits : [];

  const chBox = el("div", "detail-section");
  chBox.appendChild(el("h3", "", `Değişen Dosyalar (${changed.length})`));
  if (changed.length === 0) {
    chBox.appendChild(el("p", "empty-card", "Çalışma ağacı temiz (değişiklik yok)."));
  } else {
    chBox.appendChild(el("pre", "task-log-tail", changed.join("\n")));
  }
  frag.appendChild(chBox);

  const cmBox = el("div", "detail-section");
  cmBox.appendChild(el("h3", "", `Son Commit'ler (${commits.length})`));
  if (commits.length === 0) {
    cmBox.appendChild(el("p", "empty-card", "Henüz commit yok."));
  } else {
    cmBox.appendChild(el("pre", "task-log-tail", commits.join("\n")));
  }
  frag.appendChild(cmBox);
  return frag;
}

function buildSkillsDetailContent(data) {
  const frag = document.createDocumentFragment();
  const sc = data.skillCandidates || {};
  const list = Array.isArray(sc.pending) ? sc.pending : [];
  if (list.length === 0) {
    frag.appendChild(el("p", "empty-card", "İnceleme bekleyen tekrar-hata skill adayı yok."));
    return frag;
  }
  for (const item of list) {
    const card = el("div", "detail-section");
    const head = el("div", "pill-head");
    head.appendChild(el("strong", "", `${item.id || "aday"} (${item.seenCount || 0}x)`));
    head.appendChild(el("span", "badge badge-warn", item.source || "audit_error"));
    card.appendChild(head);
    card.appendChild(el("p", "", item.sampleError || "Özet yok"));
    if (item.sampleSummary) {
      card.appendChild(el("pre", "task-log-tail", item.sampleSummary));
    }
    frag.appendChild(card);
  }
  return frag;
}

function buildQuotaDetailContent(data) {
  const frag = document.createDocumentFragment();
  const r = data.runnerState || {};
  const box = el("div", "detail-section");
  const lines = [
    `Durum: ${r.status || "idle"}`,
    `Aktif Görev: ${r.currentTaskId ? `${r.currentTaskId} — ${r.currentTaskTitle || ""}` : "—"}`,
    `Tamamlanan Tur: ${r.completedRuns || 0}`,
    `Kota Bekleme Denemesi: ${r.quotaRetryCount || 0}`,
    `Kalan Bekleme: ${r.quotaRemainingSeconds || 0} sn`,
  ];
  box.appendChild(el("pre", "task-log-tail", lines.join("\n")));
  if (r.lastError) {
    box.appendChild(el("h3", "", "Son Mesaj / Hata"));
    box.appendChild(el("pre", "task-log-tail", r.lastError));
  }
  frag.appendChild(box);
  return frag;
}

function openDetailDialog(ctx) {
  openDetailContext = ctx;
  lastDetailSignature = null;
  const dlg = document.getElementById("detail-dialog");
  const bodyEl = document.getElementById("detail-dialog-body");
  if (lastSnapshot) {
    renderDetailDialogBody(lastSnapshot, true);
  }
  bodyEl.scrollTop = 0;
  if (!dlg.open) {
    dlg.showModal();
  }
}

function renderSnapshot(data) {
  lastSnapshot = data;
  activeProjectId = data.activeProjectId || activeProjectId;

  renderProjectTabs(data.projects, activeProjectId);
  renderOtherAgents(data.otherActiveAgents);

  document.getElementById("project-name").textContent = data.projectName || "—";
  document.getElementById("last-updated").textContent = `Son: ${formatTime(data.generatedAt)}`;
  document.getElementById("git-head-footer").textContent = `HEAD: ${String(data.gitHeadSha || "NO_GIT").slice(0, 8)}`;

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

  const activeAgents = Array.isArray(data.agents) ? data.agents.filter((a) => a.status === "active").length : 0;

  if (stopInfo.active) {
    healthPill.className = "badge badge-err";
    healthPill.textContent = "DURDURULDU";
    alertBanner.hidden = false;
    alertBanner.textContent = `Acil Durdurma Aktif: ${stopInfo.reason || "Operatör tarafından durduruldu."}`;
  } else if (tel.tripped) {
    healthPill.className = "badge badge-err";
    healthPill.textContent = "KESİLDİ";
    alertBanner.hidden = false;
    alertBanner.textContent = `Devre Kesici Durdurdu: ${tel.tripReason || "İnsan incelemesi gerekiyor."}`;
  } else if (data.runnerState && data.runnerState.waitingQuota) {
    healthPill.className = "badge badge-warn";
    healthPill.textContent = "KOTA BEKLENİYOR";
    alertBanner.hidden = false;
    const rem = data.runnerState.quotaRemainingSeconds || 0;
    alertBanner.textContent = rem > 0
      ? `AI kotası/rate-limit bekleniyor (${rem} sn sonra otomatik devam edecek).`
      : "AI kotası/rate-limit bekleniyor; otomatik devam edecek.";
  } else if (data.taskStateError) {
    healthPill.className = "badge badge-warn";
    healthPill.textContent = "DURUM HATASI";
    alertBanner.hidden = false;
    alertBanner.textContent = data.taskStateError;
  } else if (activeAgents > 0) {
    healthPill.className = "badge badge-ok";
    healthPill.textContent = `${activeAgents} ÇALIŞIYOR`;
    alertBanner.hidden = true;
  } else {
    healthPill.className = "badge badge-neutral";
    healthPill.textContent = "HAZIR";
    alertBanner.hidden = true;
  }

  renderAgents(data.agents);
  renderStudio(data);
  renderStaging(data);
  renderSummaryHub(data);

  const detailDialog = document.getElementById("detail-dialog");
  if (detailDialog && detailDialog.open && openDetailContext) {
    renderDetailDialogBody(data, false);
  }
}

function formatBytesTr(bytes) {
  const num = Number(bytes || 0);
  if (!Number.isFinite(num) || num <= 0) return "0 KB";
  if (num >= 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(num / 1024))} KB`;
}

function renderStudio(data) {
  const section = document.getElementById("studio-section");
  const studio = data.studio;
  if (!section || !studio || !studio.available) {
    if (section) section.hidden = true;
    return;
  }

  section.hidden = false;
  const controlWarning = document.getElementById("studio-control-warning");
  const uploadBtn = document.getElementById("studio-upload-btn");
  const genBtn = document.getElementById("studio-generate-btn");
  const hfSaveBtn = document.getElementById("studio-hf-save-btn");
  const readinessBadge = document.getElementById("studio-readiness-badge");
  const voiceCount = document.getElementById("studio-voice-count");
  const voiceList = document.getElementById("studio-voice-list");
  const scriptSelect = document.getElementById("studio-script-select");
  const sampleSelect = document.getElementById("studio-sample-select");
  const hfDetails = document.getElementById("studio-hf-details");
  const hfSummary = document.getElementById("studio-hf-summary");

  const vc = studio.voiceClone || {};
  const scripts = Array.isArray(studio.scripts) ? studio.scripts : [];
  const samples = Array.isArray(studio.voiceSamples) ? studio.voiceSamples : [];
  const job = studio.job || { status: "idle" };
  const isRunning = job.status === "running";
  const controlsAllowed = Boolean(data.controlEnabled);

  controlWarning.hidden = controlsAllowed;

  if (!vc.venvReady) {
    readinessBadge.className = "badge badge-warn";
    readinessBadge.textContent = ".venv-clone eksik";
  } else if (!vc.hfTokenSet) {
    readinessBadge.className = "badge badge-warn";
    readinessBadge.textContent = "HF Token Gerekli";
  } else if (samples.length === 0) {
    readinessBadge.className = "badge badge-warn";
    readinessBadge.textContent = "Ses Kaydı Bekleniyor";
  } else {
    readinessBadge.className = "badge badge-ok";
    readinessBadge.textContent = "Kendi Sesinle Hazır ($0)";
  }

  if (!studioHfInitialized) {
    studioHfInitialized = true;
    hfDetails.open = !vc.hfTokenSet;
  }
  hfSummary.textContent = vc.hfTokenSet
    ? "Hugging Face Token (Kayıtlı ✓ — Güncellemek için aç)"
    : "Hugging Face Token (Ses Klonu İçin Tek Seferlik Gerekli)";

  voiceCount.textContent = `${samples.length} kayıt`;
  voiceCount.className = samples.length > 0 ? "badge badge-ok" : "badge badge-neutral";

  clearNode(voiceList);
  if (samples.length === 0) {
    voiceList.appendChild(el("span", "studio-hint", "Henüz yüklenmiş ses örneği yok."));
  } else {
    for (const smp of samples.slice(0, 5)) {
      voiceList.appendChild(el("span", "hap-chip", `${smp.name} (${formatBytesTr(smp.sizeBytes)})`));
    }
  }

  const scriptSig = JSON.stringify(scripts.map((s) => `${s.id}:${s.title}:${s.sceneCount}`));
  if (scriptSig !== lastSectionSigs.studioScripts) {
    lastSectionSigs.studioScripts = scriptSig;
    const prevVal = scriptSelect.value;
    clearNode(scriptSelect);
    for (const sc of scripts) {
      const opt = document.createElement("option");
      opt.value = sc.id;
      const tag = sc.engine === "progression" ? "V3 Görsel" : "V2 Sim";
      opt.textContent = `[${tag}] ${sc.title} (${sc.sceneCount} sahne)`;
      scriptSelect.appendChild(opt);
    }
    if (prevVal && scripts.some((s) => s.id === prevVal)) {
      scriptSelect.value = prevVal;
    }
  }

  const sampleSig = JSON.stringify(samples.map((s) => `${s.name}:${s.sizeBytes}`));
  if (sampleSig !== lastSectionSigs.studioSamples) {
    lastSectionSigs.studioSamples = sampleSig;
    const prevSample = sampleSelect.value;
    clearNode(sampleSelect);
    if (samples.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "— Ses kaydı yok (varsayılan yerel TTS) —";
      sampleSelect.appendChild(opt);
    } else {
      for (const smp of samples) {
        const opt = document.createElement("option");
        opt.value = smp.name;
        opt.textContent = `${smp.name} (${formatBytesTr(smp.sizeBytes)})`;
        sampleSelect.appendChild(opt);
      }
      const noCloneOpt = document.createElement("option");
      noCloneOpt.value = "";
      noCloneOpt.textContent = "Varsayılan TTS (Ses klonu olmadan)";
      sampleSelect.appendChild(noCloneOpt);
      if (prevSample && samples.some((s) => s.name === prevSample)) {
        sampleSelect.value = prevSample;
      } else {
        sampleSelect.value = samples[0].name;
      }
    }
  }

  uploadBtn.disabled = !controlsAllowed;
  hfSaveBtn.disabled = !controlsAllowed;
  genBtn.disabled = !controlsAllowed || isRunning || scripts.length === 0;
  genBtn.textContent = isRunning ? "Video Üretiliyor..." : "Kendi Sesimle Video Oluştur ($0)";

  const jobBox = document.getElementById("studio-job-box");
  const jobBadge = document.getElementById("studio-job-badge");
  const jobStatus = document.getElementById("studio-job-status");
  const jobProgress = document.getElementById("studio-job-progress");
  const jobLog = document.getElementById("studio-job-log");

  const hasJobInfo = Boolean(studioActionNotice) || (job.status && job.status !== "idle");
  jobBox.hidden = !hasJobInfo;

  if (job.status === "running") {
    jobBadge.className = "badge badge-warn";
    jobBadge.textContent = "ÜRETİLİYOR";
    jobProgress.hidden = false;
    jobStatus.textContent = studioActionNotice || `${job.script} (${job.formats}) yerel olarak işleniyor...`;
  } else if (job.status === "done") {
    jobBadge.className = "badge badge-ok";
    jobBadge.textContent = "TAMAMLANDI";
    jobProgress.hidden = true;
    jobStatus.textContent = studioActionNotice || `${job.script} hazır! Aşağıdaki "Onay Bekleyen Çıktılar" bölümünden izleyip onaylayabilirsiniz.`;
  } else if (job.status === "error") {
    jobBadge.className = "badge badge-err";
    jobBadge.textContent = "HATA";
    jobProgress.hidden = true;
    jobStatus.textContent = studioActionNotice || `${job.script} üretimi hata ile durdu (kod: ${job.exitCode}).`;
  } else {
    jobBadge.className = "badge badge-ok";
    jobBadge.textContent = "BİLGİ";
    jobProgress.hidden = true;
    jobStatus.textContent = studioActionNotice;
  }

  const logs = Array.isArray(job.logTail) ? job.logTail : [];
  if (logs.length > 0 && job.status !== "idle") {
    jobLog.hidden = false;
    jobLog.textContent = logs.join("\n");
    jobLog.scrollTop = jobLog.scrollHeight;
  } else {
    jobLog.hidden = true;
    jobLog.textContent = "";
  }

  if (lastStudioJobStatus === "running" && job.status === "done") {
    lastStagingSignature = null;
  }
  lastStudioJobStatus = job.status || "idle";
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
  note.textContent = `${items.length} öğe`;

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
      badges.appendChild(el("span", "badge badge-warn", item.queuedDryRun ? "Kuyrukta (Dry-Run)" : "Kuyrukta"));
    } else {
      badges.appendChild(el("span", "badge badge-ok", "Onay Bekliyor"));
    }
    if (item.requiresAiDisclosure) {
      badges.appendChild(el("span", "badge badge-warn", "AI Disclosure"));
    }
    body.appendChild(badges);

    const dur = Number.isFinite(Number(item.durationSec)) ? `${Number(item.durationSec).toFixed(1)}s` : "—";
    const size = Number.isFinite(Number(item.sizeMb)) ? `${Number(item.sizeMb).toFixed(2)} MB` : "—";
    const cost = Number.isFinite(Number(item.costUsd)) ? `$${Number(item.costUsd).toFixed(2)}` : "$0.00";
    body.appendChild(el("p", "staging-meta", `${dur} · ${size} · ${cost}`));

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

function isBlockingDialogOrVideoActive() {
  const grid = document.getElementById("staging-grid");
  if (grid) {
    for (const v of grid.querySelectorAll("video")) {
      if (!v.paused && !v.ended) return true;
    }
  }
  const stopDlg = document.getElementById("confirm-stop-dialog");
  const approveDlg = document.getElementById("approve-publish-dialog");
  return Boolean((stopDlg && stopDlg.open) || (approveDlg && approveDlg.open));
}

function updatePolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  if (document.getElementById("auto-refresh").checked) {
    pollTimer = setInterval(() => {
      if (!isBlockingDialogOrVideoActive()) {
        fetchSnapshot();
      }
    }, POLL_INTERVAL_MS);
  }
}

function setupDialogClosedByFallback() {
  if ("closedBy" in HTMLDialogElement.prototype) return;
  const outside = (e, dlg) => {
    const r = dlg.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const dlg of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    dlg.addEventListener("pointerdown", (e) => {
      pressedOutside = outside(e, dlg);
    });
    dlg.addEventListener("pointerup", (e) => {
      if (pressedOutside && outside(e, dlg)) dlg.close();
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  setupDialogClosedByFallback();

  const detailDialog = document.getElementById("detail-dialog");
  detailDialog.addEventListener("close", () => {
    detailDialog.returnValue = "";
    openDetailContext = null;
    lastDetailSignature = null;
  });

  document.getElementById("tile-tasks").addEventListener("click", () => openDetailDialog({ type: "tasks" }));
  document.getElementById("tile-telemetry").addEventListener("click", () => openDetailDialog({ type: "telemetry" }));
  document.getElementById("tile-audit").addEventListener("click", () => openDetailDialog({ type: "audit" }));
  document.getElementById("tile-notes").addEventListener("click", () => openDetailDialog({ type: "notes" }));
  const tileGit = document.getElementById("tile-git");
  if (tileGit) tileGit.addEventListener("click", () => openDetailDialog({ type: "git" }));
  const tileSkills = document.getElementById("tile-skills");
  if (tileSkills) tileSkills.addEventListener("click", () => openDetailDialog({ type: "skills" }));
  const tileQuota = document.getElementById("tile-quota");
  if (tileQuota) tileQuota.addEventListener("click", () => openDetailDialog({ type: "quota" }));

  document.getElementById("refresh-btn").addEventListener("click", fetchSnapshot);
  document.getElementById("auto-refresh").addEventListener("change", updatePolling);
  document.getElementById("reset-agent-filter").addEventListener("click", () => {
    selectedAgentId = null;
    if (lastSnapshot) {
      renderAgents(lastSnapshot.agents);
      renderSummaryHub(lastSnapshot);
    }
  });

  const dialog = document.getElementById("confirm-stop-dialog");
  const reasonInput = document.getElementById("stop-reason-input");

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

  const voiceForm = document.getElementById("studio-voice-form");
  const voiceInput = document.getElementById("studio-voice-input");
  const uploadBtn = document.getElementById("studio-upload-btn");
  if (voiceForm && voiceInput) {
    voiceForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const file = voiceInput.files && voiceInput.files[0];
      if (!file) {
        studioActionNotice = "Lütfen önce bir ses dosyası seçin.";
        if (lastSnapshot) renderStudio(lastSnapshot);
        voiceInput.focus();
        return;
      }
      if (file.size > 20 * 1024 * 1024) {
        studioActionNotice = "Ses dosyası 20 MB sınırını aşıyor.";
        if (lastSnapshot) renderStudio(lastSnapshot);
        return;
      }
      uploadBtn.disabled = true;
      studioActionNotice = `Ses yükleniyor: ${file.name}...`;
      if (lastSnapshot) renderStudio(lastSnapshot);
      try {
        const qs = new URLSearchParams({
          project: activeProjectId || "",
          filename: file.name || "my_voice.m4a",
        });
        const resp = await fetch(`/api/studio/upload-voice?${qs.toString()}`, {
          method: "POST",
          headers: {
            "Content-Type": file.type || "application/octet-stream",
            "X-Mission-Control-Action": "1",
          },
          body: file,
        });
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          throw new Error(payload.error || `HTTP ${resp.status}`);
        }
        voiceInput.value = "";
        studioActionNotice = `Ses kaydedildi: ${payload.filename} (${formatBytesTr(payload.sizeBytes)}). Artık video üretebilirsiniz.`;
        lastSectionSigs.studioSamples = null;
        await fetchSnapshot();
      } catch (err) {
        studioActionNotice = `Ses yüklenemedi: ${err.message}`;
        if (lastSnapshot) renderStudio(lastSnapshot);
      } finally {
        uploadBtn.disabled = false;
      }
    });
  }

  const hfToggle = document.getElementById("studio-hf-toggle");
  const hfInput = document.getElementById("studio-hf-input");
  const hfForm = document.getElementById("studio-hf-form");
  const hfSaveBtn = document.getElementById("studio-hf-save-btn");
  if (hfToggle && hfInput) {
    hfToggle.addEventListener("click", () => {
      const reveal = hfInput.type === "password";
      hfInput.type = reveal ? "text" : "password";
      hfToggle.setAttribute("aria-pressed", reveal ? "true" : "false");
      hfToggle.textContent = reveal ? "Gizle" : "Göster";
    });
  }
  if (hfForm && hfInput) {
    hfForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const token = hfInput.value.trim();
      if (!token) {
        hfInput.focus();
        return;
      }
      hfSaveBtn.disabled = true;
      studioActionNotice = "HF token .env dosyasına kaydediliyor...";
      if (lastSnapshot) renderStudio(lastSnapshot);
      try {
        const resp = await fetch("/api/studio/save-hf-token", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Mission-Control-Action": "1",
          },
          body: JSON.stringify({ projectId: activeProjectId, token }),
        });
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          throw new Error(payload.error || `HTTP ${resp.status}`);
        }
        hfInput.value = "";
        hfInput.type = "password";
        if (hfToggle) {
          hfToggle.setAttribute("aria-pressed", "false");
          hfToggle.textContent = "Göster";
        }
        studioActionNotice = "HF token güvenle kaydedildi ✓";
        await fetchSnapshot();
      } catch (err) {
        studioActionNotice = `HF token kaydedilemedi: ${err.message}`;
        if (lastSnapshot) renderStudio(lastSnapshot);
      } finally {
        hfSaveBtn.disabled = false;
      }
    });
  }

  const genForm = document.getElementById("studio-generate-form");
  const scriptSelect = document.getElementById("studio-script-select");
  const sampleSelect = document.getElementById("studio-sample-select");
  if (genForm) {
    genForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const script = scriptSelect ? scriptSelect.value : "";
      const voiceSample = sampleSelect ? sampleSelect.value : "";
      const fmtChecked = genForm.querySelector('input[name="studio-format"]:checked');
      const formats = fmtChecked ? fmtChecked.value : "16:9,9:16";
      if (!script) return;
      studioActionNotice = "";
      try {
        const resp = await fetch("/api/studio/generate", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Mission-Control-Action": "1",
          },
          body: JSON.stringify({
            projectId: activeProjectId,
            script,
            voiceSample,
            formats,
            useVoiceClone: Boolean(voiceSample),
          }),
        });
        const payload = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          throw new Error(payload.error || `HTTP ${resp.status}`);
        }
        await fetchSnapshot();
      } catch (err) {
        studioActionNotice = `Video başlatılamadı: ${err.message}`;
        if (lastSnapshot) renderStudio(lastSnapshot);
      }
    });
  }

  fetchSnapshot();
  updatePolling();
});
