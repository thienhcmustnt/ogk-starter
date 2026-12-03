/**
 * OGK Parent Web Dashboard — Complete Client (Member 3 / Bạn B).
 * Connects directly to FastAPI `/api/v1/*` endpoints with session cookie + `X-CSRF-Token`.
 * Features:
 *  - 6-group category time budgets (`category_rules`) with NT4 reasons
 *  - Quick search over 220+ categorized domains (`GET /api/v1/policy/domains/catalog`)
 *  - Mobile-responsive layout & touch-enabled 7x48 schedule matrix (390x844+)
 */

const state = {
  user: null,
  csrfToken: "",
  children: [],
  activeChildId: null,
  policy: null,          // PolicyConfigPayload from GET /api/v1/policy/{child_id}
  catalogDomains: [],    // Cached from GET /api/v1/policy/domains/catalog
  usageChart: null,
  isDraggingGrid: false,
  dragPaintValue: true,
};

const DAY_LABELS = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

const CATEGORY_ORDER = [
  "education",
  "entertainment",
  "gaming",
  "social_media",
  "age_inappropriate",
  "uncategorized",
];

const CATEGORY_META = {
  education: {
    label: "Giáo dục & Học tập",
    badge: "bg-emerald-100 text-emerald-800",
    defaultLimit: null,
    defaultBlocked: false,
    defaultReason: "Học tập luôn được mở và không giới hạn thời lượng.",
  },
  entertainment: {
    label: "Giải trí phù hợp lứa tuổi",
    badge: "bg-sky-100 text-sky-800",
    defaultLimit: 45,
    defaultBlocked: false,
    defaultReason: "Giải trí phù hợp lứa tuổi tối đa 45 phút mỗi ngày để bảo vệ mắt.",
  },
  gaming: {
    label: "Trò chơi (Gaming)",
    badge: "bg-amber-100 text-amber-800",
    defaultLimit: 30,
    defaultBlocked: false,
    defaultReason: "Trò chơi trực tuyến giới hạn 30 phút mỗi ngày.",
  },
  social_media: {
    label: "Mạng xã hội",
    badge: "bg-rose-100 text-rose-800",
    defaultLimit: 0,
    defaultBlocked: true,
    defaultReason: "Mạng xã hội không phù hợp cho học sinh tiểu học (6-11 tuổi).",
  },
  age_inappropriate: {
    label: "Không phù hợp lứa tuổi",
    badge: "bg-red-100 text-red-900",
    defaultLimit: 0,
    defaultBlocked: true,
    defaultReason: "Nội dung không phù hợp với lứa tuổi 6-11.",
  },
  uncategorized: {
    label: "Chưa phân loại / Khác",
    badge: "bg-slate-200 text-slate-700",
    defaultLimit: null,
    defaultBlocked: false,
    defaultReason: "Cho phép truy cập với giám sát minh bạch và có thể báo chặn nhầm nếu cần.",
  },
};

// ---------------------------------------------------------------------------
// Helpers & Toast
// ---------------------------------------------------------------------------
function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = `fixed bottom-4 left-4 right-4 sm:left-auto sm:right-4 z-50 sm:max-w-sm rounded-xl px-4 py-3 text-sm text-white shadow-lg ${
    isError ? "bg-rose-600" : "bg-emerald-600"
  }`;
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), 3500);
}

async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !(options.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
  }
  const method = (options.method || "GET").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const res = await fetch(url, { credentials: "same-origin", ...options, headers });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    const detail = Array.isArray(data?.detail)
      ? data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ")
      : data?.detail || `HTTP ${res.status}`;
    throw new Error(detail);
  }
  return data;
}

function formatDuration(sec) {
  const mins = Math.round((sec || 0) / 60);
  if (mins < 60) return `${mins} phút`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return `${h}g ${m}p`;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isProtectedNT6Domain(domain) {
  const d = String(domain || "").trim().toLowerCase().replace(/\.+$/, "");
  const whitelist = state.policy?.whitelist_emergency || [];
  return whitelist.some((safe) => d === safe || d.endsWith(`.${safe}`));
}

// ---------------------------------------------------------------------------
// Auth & Bootstrapping
// ---------------------------------------------------------------------------
async function initApp() {
  document.addEventListener("mouseup", () => {
    state.isDraggingGrid = false;
  });
  document.addEventListener("touchend", () => {
    state.isDraggingGrid = false;
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    document.getElementById("login-msg").textContent = "";
    try {
      const data = await apiFetch("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("email").value,
          password: document.getElementById("password").value,
        }),
      });
      onAuthenticated(data);
    } catch (err) {
      document.getElementById("login-msg").textContent = err.message;
    }
  });

  // Event delegation for domain catalog quick actions
  const catalogListEl = document.getElementById("domain-catalog-list");
  if (catalogListEl) {
    catalogListEl.addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-catalog-action]");
      if (!btn) return;
      const action = btn.dataset.catalogAction;
      const domain = btn.dataset.domain;
      const category = btn.dataset.category;
      if (!domain) return;
      if (action === "quick-block") {
        await quickBlockCatalogDomain(domain, category);
      } else if (action === "quick-unblock") {
        await quickUnblockDomain(domain);
      } else if (action === "prefill") {
        prefillDomainForm(domain, category);
      }
    });
  }

  // Auto-restore existing session on page refresh
  try {
    const me = await apiFetch("/api/v1/auth/me");
    onAuthenticated(me);
  } catch {
    // Not logged in yet
  }
}

function onAuthenticated(data) {
  if (data.user.role === "child-view") {
    window.location.href = "/child-view";
    return;
  }
  state.user = data.user;
  state.csrfToken = data.csrf_token;
  state.children = data.children || [];
  state.activeChildId = state.children[0]?.id ?? null;

  document.getElementById("login-section").classList.add("hidden");
  document.getElementById("dashboard-section").classList.remove("hidden");
  document.getElementById("welcome-title").textContent = `Xin chào, ${data.user.full_name}`;

  const sel = document.getElementById("child-select");
  sel.innerHTML = state.children
    .map((c) => `<option value="${c.id}">${escapeHtml(c.display_name)} (${escapeHtml(c.age_group)} tuổi)</option>`)
    .join("");

  if (state.activeChildId) {
    refreshAll();
  }
}

async function logout() {
  try {
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
  } finally {
    window.location.reload();
  }
}

function onChildChange() {
  state.activeChildId = Number(document.getElementById("child-select").value);
  refreshAll();
}

function switchTab(tabName) {
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  document.getElementById(`tab-${tabName}`).classList.remove("hidden");
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
}

// ---------------------------------------------------------------------------
// Load All Dashboard Data
// ---------------------------------------------------------------------------
async function refreshAll() {
  if (!state.activeChildId) return;
  const cid = state.activeChildId;
  try {
    const catalogPromise = state.catalogDomains.length
      ? Promise.resolve({ domains: state.catalogDomains })
      : apiFetch("/api/v1/policy/domains/catalog");

    const [summary, policyEnv, devices, reqs, audits, catalogRes] = await Promise.all([
      apiFetch(`/api/v1/reports/${cid}/summary?days=7`),
      apiFetch(`/api/v1/policy/${cid}`),
      apiFetch(`/api/v1/enroll/devices/${cid}`),
      apiFetch(`/api/v1/requests/${cid}`),
      apiFetch(`/api/v1/reports/${cid}/audit-logs?limit=50`),
      catalogPromise.catch(() => ({ domains: [] })),
    ]);
    state.policy = policyEnv.policy;
    if (Array.isArray(catalogRes?.domains)) {
      state.catalogDomains = catalogRes.domains;
    }

    renderOverview(summary, devices);
    renderPolicyForms(state.policy);
    renderCategoryRules(state.policy);
    renderFilters(state.policy);
    renderDomainCatalog();
    renderDevices(devices);
    renderRequests(reqs);
    renderAuditLogs(audits);
  } catch (err) {
    showToast(`Không tải được dữ liệu: ${err.message}`, true);
  }
}

// ---------------------------------------------------------------------------
// Tab 1: Overview & Chart.js
// ---------------------------------------------------------------------------
function renderOverview(summary, devices) {
  document.getElementById("kpi-duration").textContent = formatDuration(summary.total_duration_sec);
  document.getElementById("kpi-blocked").textContent = summary.total_blocked_events;
  document.getElementById("kpi-requests").textContent = summary.pending_requests_count;
  const activeCount = devices.filter((d) => !d.revoked_at).length;
  document.getElementById("kpi-devices").textContent = activeCount;

  const pill = document.getElementById("pending-req-pill");
  if (summary.pending_requests_count > 0) {
    pill.textContent = summary.pending_requests_count;
    pill.classList.remove("hidden");
  } else {
    pill.classList.add("hidden");
  }

  // Daily Bar Chart
  const ctx = document.getElementById("usage-chart");
  if (state.usageChart) state.usageChart.destroy();
  state.usageChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels: summary.daily_usage.map((d) => d.date.slice(5)),
      datasets: [
        {
          label: "Phút sử dụng",
          data: summary.daily_usage.map((d) => Math.round(d.total_duration_sec / 60)),
          backgroundColor: "#4f46e5",
          borderRadius: 6,
        },
        {
          label: "Lượt bị chặn",
          data: summary.daily_usage.map((d) => d.blocked_count),
          backgroundColor: "#f43f5e",
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: { y: { beginAtZero: true } },
    },
  });

  // Top Apps
  const appsEl = document.getElementById("top-apps-list");
  appsEl.innerHTML = summary.top_apps.length
    ? summary.top_apps
        .map(
          (a) => `<div class="flex justify-between items-center gap-2 bg-slate-50 px-3 py-2 rounded-lg">
            <span class="font-mono text-xs font-semibold truncate">${escapeHtml(a.subject)}</span>
            <span class="text-xs text-slate-600 shrink-0">${formatDuration(a.total_duration_sec)} (${a.count} lượt)</span>
          </div>`
        )
        .join("")
    : `<p class="text-xs text-slate-400">Chưa có dữ liệu ứng dụng.</p>`;

  // Top Domains
  const domEl = document.getElementById("top-domains-list");
  domEl.innerHTML = summary.top_domains.length
    ? summary.top_domains
        .map(
          (d) => `<div class="flex justify-between items-center gap-2 bg-slate-50 px-3 py-2 rounded-lg">
            <span class="font-mono text-xs font-semibold truncate">${escapeHtml(d.subject)}</span>
            <span class="text-xs text-slate-600 shrink-0">${d.count} truy vấn · ${formatDuration(d.total_duration_sec)}</span>
          </div>`
        )
        .join("")
    : `<p class="text-xs text-slate-400">Chưa có dữ liệu tên miền.</p>`;
}

function exportReport(format) {
  window.open(`/api/v1/reports/${state.activeChildId}/export?format=${format}&days=7`, "_blank");
}

async function purgeAllData() {
  if (!confirm("Bạn chắc chắn muốn XÓA TOÀN BỘ dữ liệu hoạt động của con trên máy chủ và gửi lệnh xóa cache về máy trẻ?")) {
    return;
  }
  try {
    const res = await apiFetch(`/api/v1/reports/${state.activeChildId}/purge`, { method: "DELETE" });
    showToast(`Đã xóa ${res.events_deleted} sự kiện và gửi lệnh PURGE_CACHE tới ${res.devices_notified} thiết bị.`);
    refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ---------------------------------------------------------------------------
// Tab 2: Quota & Interactive 7x48 Schedule Matrix (Mouse + Touch)
// ---------------------------------------------------------------------------
function renderPolicyForms(pol) {
  document.getElementById("policy-ver-badge").textContent = `v${pol.version}`;
  document.getElementById("inp-weekday-quota").value = pol.weekday_quota_minutes;
  document.getElementById("inp-weekend-quota").value = pol.weekend_quota_minutes;
  document.getElementById("inp-grace-sec").value = pol.grace_period_seconds;
  document.getElementById("chk-safesearch").checked = !!pol.enforce_safesearch;
  document.getElementById("chk-doh").checked = !!pol.block_doh_endpoints;
  renderScheduleGrid(pol.schedule_matrix);
}

function renderScheduleGrid(matrix) {
  const table = document.getElementById("schedule-grid");
  let headerHtml = `<thead><tr><th class="pr-2 text-left sticky left-0 bg-white z-10">Ngày</th>`;
  for (let h = 0; h < 24; h++) {
    headerHtml += `<th colspan="2" class="text-center text-slate-400 font-normal border-l border-slate-200">${String(h).padStart(2, "0")}</th>`;
  }
  headerHtml += `</tr></thead><tbody>`;

  for (let d = 0; d < 7; d++) {
    headerHtml += `<tr><td class="pr-2 font-bold text-slate-600 sticky left-0 bg-white z-10">${DAY_LABELS[d]}</td>`;
    for (let s = 0; s < 48; s++) {
      const allowed = !!matrix[d][s];
      const cls = allowed ? "bg-emerald-400 hover:bg-emerald-500" : "bg-slate-200 hover:bg-slate-300";
      headerHtml += `<td class="slot-cell border border-white ${cls}" data-d="${d}" data-s="${s}" title="${DAY_LABELS[d]} ${String(Math.floor(s / 2)).padStart(2, "0")}:${s % 2 ? "30" : "00"}"></td>`;
    }
    headerHtml += `</tr>`;
  }
  headerHtml += `</tbody>`;
  table.innerHTML = headerHtml;

  table.querySelectorAll(".slot-cell").forEach((cell) => {
    cell.addEventListener("mousedown", (e) => {
      e.preventDefault();
      const d = Number(cell.dataset.d);
      const s = Number(cell.dataset.s);
      state.isDraggingGrid = true;
      state.dragPaintValue = !state.policy.schedule_matrix[d][s];
      paintCell(cell, d, s, state.dragPaintValue);
    });
    cell.addEventListener("mouseenter", () => {
      if (!state.isDraggingGrid) return;
      paintCell(cell, Number(cell.dataset.d), Number(cell.dataset.s), state.dragPaintValue);
    });
    cell.addEventListener("touchstart", (e) => {
      const d = Number(cell.dataset.d);
      const s = Number(cell.dataset.s);
      state.isDraggingGrid = true;
      state.dragPaintValue = !state.policy.schedule_matrix[d][s];
      paintCell(cell, d, s, state.dragPaintValue);
      if (e.cancelable) e.preventDefault();
    }, { passive: false });
  });

  if (!table.dataset.touchBound) {
    table.dataset.touchBound = "1";
    table.addEventListener("touchmove", (e) => {
      if (!state.isDraggingGrid || !e.touches.length) return;
      const t = e.touches[0];
      const target = document.elementFromPoint(t.clientX, t.clientY);
      if (target && target.classList.contains("slot-cell")) {
        paintCell(target, Number(target.dataset.d), Number(target.dataset.s), state.dragPaintValue);
      }
      if (e.cancelable) e.preventDefault();
    }, { passive: false });
  }
}

function paintCell(cell, d, s, val) {
  state.policy.schedule_matrix[d][s] = val;
  cell.className = `slot-cell border border-white ${
    val ? "bg-emerald-400 hover:bg-emerald-500" : "bg-slate-200 hover:bg-slate-300"
  }`;
}

function applyPresetSchedule(kind) {
  if (!state.policy) return;
  state.policy.schedule_matrix = Array.from({ length: 7 }, () =>
    Array.from({ length: 48 }, (_, slot) => {
      if (kind === "all") return true;
      if (kind === "evening") return slot >= 36 && slot < 42; // 18:00 - 21:00
      return slot >= 14 && slot < 42; // 07:00 - 21:00
    })
  );
  renderScheduleGrid(state.policy.schedule_matrix);
}

// ---------------------------------------------------------------------------
// Tab 3A: Category Budgets (6 Groups — `category_rules`)
// ---------------------------------------------------------------------------
function renderCategoryRules(pol) {
  const container = document.getElementById("category-rules-grid");
  if (!container) return;

  const existingMap = new Map((pol.category_rules || []).map((r) => [r.category, r]));
  const defaultAuthor = state.user?.full_name || state.user?.email || "Phụ huynh";

  container.innerHTML = CATEGORY_ORDER.map((cat) => {
    const meta = CATEGORY_META[cat];
    const rule = existingMap.get(cat) || {
      category: cat,
      daily_limit_minutes: meta.defaultLimit,
      blocked: meta.defaultBlocked,
      reason: meta.defaultReason,
      created_by: defaultAuthor,
    };
    const isBlocked = !!rule.blocked;
    const isUnlimited = !isBlocked && (rule.daily_limit_minutes === null || rule.daily_limit_minutes === undefined);
    const limitVal = isBlocked ? 0 : (rule.daily_limit_minutes ?? (meta.defaultLimit ?? 30));

    return `
      <div class="border rounded-xl p-3.5 bg-slate-50/70 space-y-2.5" data-cat-card="${cat}">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2">
            <span class="px-2.5 py-0.5 rounded-full text-xs font-semibold ${meta.badge}">${escapeHtml(meta.label)}</span>
            <code class="text-[11px] text-slate-400">${cat}</code>
          </div>
          <label class="inline-flex items-center gap-1.5 text-xs font-medium text-rose-700 cursor-pointer">
            <input type="checkbox" class="w-4 h-4 accent-rose-600"
                   data-cat-blocked="${cat}"
                   ${isBlocked ? "checked" : ""}
                   onchange="onCategoryToggleChange('${cat}')" />
            <span>Chặn hoàn toàn</span>
          </label>
        </div>

        <div class="flex flex-wrap items-center gap-3 text-xs">
          <label class="inline-flex items-center gap-1.5 cursor-pointer text-slate-700">
            <input type="checkbox" class="w-4 h-4 accent-indigo-600"
                   data-cat-unlimited="${cat}"
                   ${isUnlimited ? "checked" : ""}
                   ${isBlocked ? "disabled" : ""}
                   onchange="onCategoryToggleChange('${cat}')" />
            <span>Không giới hạn phút</span>
          </label>
          <div class="flex items-center gap-1.5 ml-auto">
            <span class="text-slate-600">Hạn mức:</span>
            <input type="number" min="0" max="1440"
                   data-cat-limit="${cat}"
                   value="${limitVal}"
                   ${isBlocked || isUnlimited ? "disabled" : ""}
                   class="w-20 border rounded-lg px-2 py-1 text-xs bg-white disabled:bg-slate-200 disabled:text-slate-400" />
            <span class="text-slate-500">phút/ngày</span>
          </div>
        </div>

        <div>
          <label class="block text-[11px] font-medium text-slate-600 mb-1">Lý do minh bạch hiển thị cho trẻ (NT4):</label>
          <input type="text" minlength="3" maxlength="300"
                 data-cat-reason="${cat}"
                 value="${escapeHtml(rule.reason || meta.defaultReason)}"
                 class="w-full border rounded-lg px-2.5 py-1.5 text-xs bg-white" />
        </div>
        <p class="text-[11px] text-slate-400">Người đặt luật: <span data-cat-author="${cat}">${escapeHtml(rule.created_by || defaultAuthor)}</span></p>
      </div>
    `;
  }).join("");
}

function onCategoryToggleChange(cat) {
  const blockedEl = document.querySelector(`[data-cat-blocked="${cat}"]`);
  const unlimitedEl = document.querySelector(`[data-cat-unlimited="${cat}"]`);
  const limitEl = document.querySelector(`[data-cat-limit="${cat}"]`);
  if (!blockedEl || !unlimitedEl || !limitEl) return;

  if (blockedEl.checked) {
    unlimitedEl.checked = false;
    unlimitedEl.disabled = true;
    limitEl.value = 0;
    limitEl.disabled = true;
  } else {
    unlimitedEl.disabled = false;
    limitEl.disabled = unlimitedEl.checked;
    if (!unlimitedEl.checked && Number(limitEl.value) === 0) {
      limitEl.value = CATEGORY_META[cat].defaultLimit ?? 30;
    }
  }
}

function readCategoryRulesFromUI() {
  const container = document.getElementById("category-rules-grid");
  if (!container || !container.children.length) {
    return state.policy?.category_rules || [];
  }
  const editorName = state.user?.full_name || state.user?.email || "Phụ huynh";
  const existingMap = new Map((state.policy?.category_rules || []).map((r) => [r.category, r]));

  return CATEGORY_ORDER.map((cat) => {
    const blocked = !!document.querySelector(`[data-cat-blocked="${cat}"]`)?.checked;
    const unlimited = !!document.querySelector(`[data-cat-unlimited="${cat}"]`)?.checked;
    const rawLimit = Number(document.querySelector(`[data-cat-limit="${cat}"]`)?.value ?? 0);
    const reasonInput = document.querySelector(`[data-cat-reason="${cat}"]`)?.value.trim() || "";
    const reason = reasonInput.length >= 3 ? reasonInput : CATEGORY_META[cat].defaultReason;

    const prev = existingMap.get(cat);
    const dailyLimit = blocked ? 0 : unlimited ? null : Math.max(0, Math.min(1440, Math.round(rawLimit)));

    const changed =
      !prev ||
      prev.blocked !== blocked ||
      prev.daily_limit_minutes !== dailyLimit ||
      prev.reason !== reason;

    return {
      category: cat,
      daily_limit_minutes: dailyLimit,
      blocked,
      reason,
      created_by: changed ? editorName : prev.created_by || editorName,
    };
  });
}

async function saveCategoryRules() {
  if (!state.policy) return;
  state.policy.category_rules = readCategoryRulesFromUI();
  await savePolicy("Cập nhật ngân sách thời gian 6 nhóm danh mục");
}

async function savePolicy(customNote = null) {
  if (!state.policy) return;
  const categoryRules = readCategoryRulesFromUI();
  const payload = {
    ...state.policy,
    category_rules: categoryRules,
    weekday_quota_minutes: Number(document.getElementById("inp-weekday-quota").value),
    weekend_quota_minutes: Number(document.getElementById("inp-weekend-quota").value),
    grace_period_seconds: Number(document.getElementById("inp-grace-sec").value),
    enforce_safesearch: document.getElementById("chk-safesearch").checked,
    block_doh_endpoints: document.getElementById("chk-doh").checked,
    change_note: customNote || document.getElementById("inp-change-note").value.trim() || "Cập nhật chính sách từ Dashboard",
  };
  delete payload.child_id;
  delete payload.version;

  try {
    const updated = await apiFetch(`/api/v1/policy/${state.activeChildId}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    state.policy = updated.policy;
    document.getElementById("inp-change-note").value = "";
    showToast(`Đã lưu Policy v${updated.policy.version} và ký HMAC-SHA256 thành công!`);
    refreshAll();
  } catch (err) {
    showToast(`Lỗi lưu Policy: ${err.message}`, true);
  }
}

// ---------------------------------------------------------------------------
// Tab 3B: Quick Search 220+ Domain Catalog (`GET /api/v1/policy/domains/catalog`)
// ---------------------------------------------------------------------------
function renderDomainCatalog() {
  const listEl = document.getElementById("domain-catalog-list");
  const badgeEl = document.getElementById("catalog-count-badge");
  if (!listEl || !badgeEl) return;

  const allDomains = state.catalogDomains || [];
  if (!allDomains.length) {
    badgeEl.textContent = "0 tên miền";
    listEl.innerHTML = `<p class="p-4 text-xs text-slate-400">Chưa có dữ liệu danh mục tên miền từ Server (chạy <code>python server/seed.py</code> để nạp 220+ tên miền).</p>`;
    return;
  }

  const query = (document.getElementById("catalog-search-input")?.value || "").trim().toLowerCase();
  const catFilter = document.getElementById("catalog-category-filter")?.value || "";

  const filtered = allDomains.filter((item) => {
    if (catFilter && item.category !== catFilter) return false;
    if (query && !item.domain.toLowerCase().includes(query)) return false;
    return true;
  });

  const maxShow = 80;
  const visible = filtered.slice(0, maxShow);
  badgeEl.textContent =
    filtered.length > maxShow
      ? `Hiển thị ${maxShow}/${filtered.length} (tổng ${allDomains.length})`
      : `${filtered.length} / ${allDomains.length} tên miền`;

  if (!visible.length) {
    listEl.innerHTML = `<p class="p-4 text-xs text-slate-400">Không tìm thấy tên miền phù hợp với từ khóa "${escapeHtml(query)}".</p>`;
    return;
  }

  const blockedSet = new Set((state.policy?.blocked_domains || []).map((r) => r.target.toLowerCase()));

  listEl.innerHTML = visible
    .map((item) => {
      const domLower = item.domain.toLowerCase();
      const catMeta = CATEGORY_META[item.category] || CATEGORY_META.uncategorized;
      const isNT6 = !!item.is_emergency_whitelist || isProtectedNT6Domain(domLower);
      const isBlocked = blockedSet.has(domLower);

      const extraTags = [
        item.is_doh_endpoint ? `<span class="px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 text-[10px] font-medium">DoH</span>` : "",
        item.is_doh_canary ? `<span class="px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 text-[10px] font-medium">DoH Canary</span>` : "",
        isNT6 ? `<span class="px-1.5 py-0.5 rounded bg-amber-100 text-amber-900 text-[10px] font-semibold">NT6 Miễn chặn</span>` : "",
        isBlocked ? `<span class="px-1.5 py-0.5 rounded bg-rose-100 text-rose-800 text-[10px] font-semibold">Đang chặn</span>` : "",
      ].join("");

      const actionBtn = isNT6
        ? `<span class="text-[11px] text-amber-700 font-medium px-2 py-1">Luôn mở</span>`
        : isBlocked
        ? `<button type="button" data-catalog-action="quick-unblock" data-domain="${escapeHtml(domLower)}" data-category="${escapeHtml(item.category)}"
                   class="bg-slate-200 hover:bg-slate-300 text-slate-700 px-2.5 py-1 rounded-lg text-[11px] font-medium">Gỡ chặn</button>`
        : `<button type="button" data-catalog-action="quick-block" data-domain="${escapeHtml(domLower)}" data-category="${escapeHtml(item.category)}"
                   class="bg-rose-600 hover:bg-rose-700 text-white px-2.5 py-1 rounded-lg text-[11px] font-semibold">Chặn nhanh</button>`;

      return `
        <div class="px-3 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-white hover:bg-slate-50">
          <div class="flex flex-wrap items-center gap-1.5 min-w-0">
            <span class="font-mono text-xs font-semibold text-slate-800 break-all">${escapeHtml(domLower)}</span>
            <span class="px-2 py-0.5 rounded-full text-[10px] font-medium ${catMeta.badge}">${escapeHtml(catMeta.label)}</span>
            ${extraTags}
          </div>
          <div class="flex items-center gap-1.5 shrink-0">
            ${
              isNT6
                ? ""
                : `<button type="button" data-catalog-action="prefill" data-domain="${escapeHtml(domLower)}" data-category="${escapeHtml(item.category)}"
                           class="bg-slate-100 hover:bg-slate-200 text-slate-700 px-2.5 py-1 rounded-lg text-[11px]">Điền form</button>`
            }
            ${actionBtn}
          </div>
        </div>
      `;
    })
    .join("");
}

function defaultReasonForCategory(category) {
  const meta = CATEGORY_META[category];
  return meta ? `Thuộc nhóm "${meta.label}" — phụ huynh tạm khóa để bảo vệ giờ học.` : "Tạm khóa theo quy định gia đình (NT4).";
}

function prefillDomainForm(domain, category) {
  const targetInput = document.getElementById("new-domain-target");
  const reasonInput = document.getElementById("new-domain-reason");
  if (!targetInput || !reasonInput) return;
  targetInput.value = domain;
  const customQuick = document.getElementById("catalog-quick-reason")?.value.trim();
  reasonInput.value = customQuick && customQuick.length >= 3 ? customQuick : defaultReasonForCategory(category);
  targetInput.scrollIntoView({ behavior: "smooth", block: "center" });
  reasonInput.focus();
  showToast(`Đã điền ${domain} vào biểu mẫu chặn tên miền.`);
}

async function quickBlockCatalogDomain(domain, category) {
  if (!state.policy) return;
  if (isProtectedNT6Domain(domain)) {
    showToast(`Không thể chặn ${domain} vì thuộc danh sách an toàn NT6.`, true);
    return;
  }
  const already = state.policy.blocked_domains.some((r) => r.target.toLowerCase() === domain.toLowerCase());
  if (already) {
    showToast(`${domain} đã có trong danh sách chặn.`);
    return;
  }
  const customQuick = document.getElementById("catalog-quick-reason")?.value.trim() || "";
  const reason = customQuick.length >= 3 ? customQuick : defaultReasonForCategory(category);
  const createdBy = state.user?.full_name || state.user?.email || "Phụ huynh";

  state.policy.blocked_domains.push({
    target: domain.toLowerCase(),
    reason,
    created_by: createdBy,
  });
  await savePolicy(`Chặn nhanh tên miền từ danh mục: ${domain}`);
}

async function quickUnblockDomain(domain) {
  if (!state.policy) return;
  const idx = state.policy.blocked_domains.findIndex((r) => r.target.toLowerCase() === domain.toLowerCase());
  if (idx === -1) return;
  state.policy.blocked_domains.splice(idx, 1);
  await savePolicy(`Gỡ chặn tên miền từ danh mục: ${domain}`);
}

// ---------------------------------------------------------------------------
// Tab 3C: Blocked Domains & Apps (NT4 / NT6)
// ---------------------------------------------------------------------------
function renderFilters(pol) {
  const domList = document.getElementById("blocked-domains-list");
  domList.innerHTML = pol.blocked_domains.length
    ? pol.blocked_domains
        .map(
          (item, idx) => `<div class="py-2.5 flex items-start justify-between gap-2">
            <div class="min-w-0">
              <p class="font-mono font-semibold text-xs text-slate-800 break-all">${escapeHtml(item.target)}</p>
              <p class="text-xs text-slate-600">Lý do (NT4): ${escapeHtml(item.reason)}</p>
              <p class="text-[11px] text-slate-400">Đặt bởi: ${escapeHtml(item.created_by)}</p>
            </div>
            <button onclick="removeRule('domain', ${idx})" class="text-xs text-rose-600 hover:underline shrink-0 px-2 py-1">Gỡ</button>
          </div>`
        )
        .join("")
    : `<p class="text-xs text-slate-400 py-2">Chưa có tên miền nào trong danh sách chặn riêng.</p>`;

  const appList = document.getElementById("blocked-apps-list");
  appList.innerHTML = pol.blocked_apps.length
    ? pol.blocked_apps
        .map(
          (item, idx) => `<div class="py-2.5 flex items-start justify-between gap-2">
            <div class="min-w-0">
              <p class="font-mono font-semibold text-xs text-slate-800 break-all">${escapeHtml(item.target)}</p>
              ${item.sha256 ? `<p class="font-mono text-[10px] text-slate-400 break-all">SHA-256: ${escapeHtml(item.sha256)}</p>` : ""}
              <p class="text-xs text-slate-600">Lý do (NT4): ${escapeHtml(item.reason)}</p>
              <p class="text-[11px] text-slate-400">Đặt bởi: ${escapeHtml(item.created_by)}</p>
            </div>
            <button onclick="removeRule('app', ${idx})" class="text-xs text-rose-600 hover:underline shrink-0 px-2 py-1">Gỡ</button>
          </div>`
        )
        .join("")
    : `<p class="text-xs text-slate-400 py-2">Chưa có ứng dụng nào bị chặn.</p>`;

  document.getElementById("nt6-whitelist-badges").innerHTML = pol.whitelist_emergency
    .map((d) => `<span class="bg-amber-100 text-amber-900 px-2 py-0.5 rounded font-mono text-xs">${escapeHtml(d)}</span>`)
    .join("");
}

async function addRule(e, kind) {
  e.preventDefault();
  if (!state.policy) return;
  const createdBy = state.user.full_name || state.user.email;
  if (kind === "domain") {
    const target = document.getElementById("new-domain-target").value.trim().toLowerCase();
    const reason = document.getElementById("new-domain-reason").value.trim();
    if (state.policy.blocked_domains.some((r) => r.target.toLowerCase() === target)) {
      showToast(`${target} đã nằm trong danh sách chặn rồi!`, true);
      return;
    }
    state.policy.blocked_domains.push({ target, reason, created_by: createdBy });
    document.getElementById("new-domain-target").value = "";
    document.getElementById("new-domain-reason").value = "";
    await savePolicy(`Thêm chặn tên miền: ${target}`);
  } else {
    const target = document.getElementById("new-app-target").value.trim().toLowerCase();
    const sha256 = document.getElementById("new-app-sha256").value.trim().toLowerCase() || null;
    const reason = document.getElementById("new-app-reason").value.trim();
    state.policy.blocked_apps.push({ target, sha256, reason, created_by: createdBy });
    document.getElementById("new-app-target").value = "";
    document.getElementById("new-app-sha256").value = "";
    document.getElementById("new-app-reason").value = "";
    await savePolicy(`Thêm chặn ứng dụng: ${target}`);
  }
}

async function removeRule(kind, idx) {
  if (!state.policy) return;
  const arr = kind === "domain" ? state.policy.blocked_domains : state.policy.blocked_apps;
  const removed = arr.splice(idx, 1)[0];
  await savePolicy(`Gỡ luật chặn: ${removed?.target || ""}`);
}

// ---------------------------------------------------------------------------
// Tab 4: Devices, Pairing Code & Real-time Commands
// ---------------------------------------------------------------------------
async function openPairingQuick() {
  switchTab("devices");
  await createPairingCode();
}

async function createPairingCode() {
  try {
    const data = await apiFetch("/api/v1/enroll/code", {
      method: "POST",
      body: JSON.stringify({ child_id: state.activeChildId }),
    });
    const serverOrigin = window.location.origin;
    const pinArg = data.cert_pin_sha256 ? ` --cert-pin ${data.cert_pin_sha256}` : "";
    const enrollCmd = `.\\.venv\\Scripts\\python.exe -m agent.service.windows_service --server ${serverOrigin}${pinArg} --enroll ${data.code} --child-name "Bé Minh"`;
    const box = document.getElementById("pairing-box");
    box.classList.remove("hidden");
    box.innerHTML = `
      <div class="space-y-1.5 min-w-0 flex-1">
        <p class="text-xs text-emerald-800">Mã ghép đôi (dùng 1 lần, hết hạn lúc ${new Date(data.expires_at).toLocaleTimeString()}):</p>
        <p class="text-2xl font-mono font-extrabold tracking-widest text-emerald-900">${escapeHtml(data.code)}</p>
        <p class="text-[11px] text-emerald-900/80">Copy chạy trực tiếp trong PowerShell (Run as Administrator) trên máy trẻ:</p>
        <code class="block text-[11px] bg-white/90 border border-emerald-200 rounded p-2 break-all text-slate-800">${escapeHtml(enrollCmd)}</code>
      </div>
      <div class="flex flex-col gap-1.5 shrink-0">
        <button onclick="navigator.clipboard?.writeText('${escapeHtml(data.code)}'); showToast('Đã sao chép mã 8 ký tự!');"
                class="bg-emerald-700 text-white px-3 py-2 rounded-lg text-xs font-medium">Sao chép mã</button>
        <button onclick="navigator.clipboard?.writeText('${escapeHtml(enrollCmd)}'); showToast('Đã sao chép lệnh ghép đôi!');"
                class="bg-white border border-emerald-400 text-emerald-800 px-3 py-1.5 rounded-lg text-xs font-medium">Sao chép lệnh</button>
      </div>
    `;
    showToast("Đã tạo mã ghép đôi 8 ký tự!");
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderDevices(devices) {
  const el = document.getElementById("devices-list");
  if (!devices.length) {
    el.innerHTML = `<p class="text-xs text-slate-400">Chưa có thiết bị nào được ghép đôi.</p>`;
    return;
  }
  el.innerHTML = devices
    .map((d) => {
      const revoked = !!d.revoked_at;
      return `<div class="border rounded-xl p-3.5 sm:p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 ${revoked ? "opacity-55 bg-slate-50" : "bg-white"}">
        <div class="min-w-0">
          <p class="font-bold text-sm break-words">${escapeHtml(d.device_name)} <span class="font-mono text-xs text-slate-400">(${escapeHtml(d.id)})</span></p>
          <p class="text-xs text-slate-500 mt-0.5">
            ${escapeHtml(d.os_version)} · Policy v${d.last_policy_version} · Đã dùng hôm nay: ${formatDuration(d.last_quota_used_sec)}
            · Tray UI: ${d.tray_visible ? '<span class="text-emerald-600 font-semibold">Đang hiện (NT1)</span>' : '<span class="text-rose-600 font-semibold">Cảnh báo ẩn!</span>'}
          </p>
        </div>
        ${
          revoked
            ? `<span class="self-start text-xs bg-slate-200 px-2.5 py-1 rounded-full">Đã thu hồi</span>`
            : `<div class="grid grid-cols-2 sm:flex sm:flex-wrap gap-1.5 text-xs shrink-0">
                <button onclick="sendCommand('${escapeHtml(d.id)}', 'LOCK_NOW')" class="bg-rose-600 hover:bg-rose-700 text-white px-3 py-2 sm:py-1.5 rounded-lg font-medium">Khóa ngay</button>
                <button onclick="sendCommand('${escapeHtml(d.id)}', 'UNLOCK_NOW')" class="bg-emerald-600 hover:bg-emerald-700 text-white px-3 py-2 sm:py-1.5 rounded-lg font-medium">Mở khóa</button>
                <button onclick="sendCommand('${escapeHtml(d.id)}', 'ADD_15M', {minutes: 15})" class="bg-indigo-600 hover:bg-indigo-700 text-white px-3 py-2 sm:py-1.5 rounded-lg font-medium">+15 phút</button>
                <button onclick="sendCommand('${escapeHtml(d.id)}', 'PAUSE_2H', {hours: 2})" class="bg-amber-500 hover:bg-amber-600 text-white px-3 py-2 sm:py-1.5 rounded-lg font-medium">Tạm nghỉ 2h</button>
                <button onclick="revokeDevice('${escapeHtml(d.id)}')" class="col-span-2 sm:col-span-1 bg-slate-200 hover:bg-slate-300 text-slate-700 px-3 py-2 sm:py-1.5 rounded-lg font-medium">Thu hồi</button>
              </div>`
        }
      </div>`;
    })
    .join("");
}

async function sendCommand(deviceId, command, payload = {}) {
  try {
    const res = await apiFetch(`/api/v1/commands/${deviceId}`, {
      method: "POST",
      body: JSON.stringify({ command, payload }),
    });
    showToast(
      res.delivered_via_ws
        ? `Đã đẩy lệnh ${command} tức thì qua WebSocket!`
        : `Thiết bị đang offline — lệnh ${command} đã xếp hàng chờ heartbeat.`
    );
    refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

async function revokeDevice(deviceId) {
  if (!confirm("Thu hồi thiết bị này? Agent sẽ không thể tiếp tục kết nối.")) return;
  try {
    await apiFetch(`/api/v1/enroll/devices/${deviceId}`, { method: "DELETE" });
    showToast("Đã thu hồi thiết bị!");
    refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ---------------------------------------------------------------------------
// Tab 5: Child Requests (NT3) & Audit Logs (NT5)
// ---------------------------------------------------------------------------
function renderRequests(reqs) {
  const el = document.getElementById("requests-list");
  if (!reqs.length) {
    el.innerHTML = `<p class="text-xs text-slate-400">Chưa có yêu cầu nào từ trẻ.</p>`;
    return;
  }
  el.innerHTML = reqs
    .map((r) => {
      const badgeColor =
        r.status === "pending"
          ? "bg-amber-100 text-amber-800"
          : r.status === "approved"
          ? "bg-emerald-100 text-emerald-800"
          : "bg-rose-100 text-rose-800";
      const typeLabel = r.request_type === "unlock_request" ? "Xin thêm giờ" : "Báo chặn nhầm";
      return `<div class="border rounded-xl p-3.5 sm:p-4 space-y-2 text-sm">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-2">
            <span class="px-2 py-0.5 rounded-full text-xs font-semibold ${badgeColor}">${escapeHtml(r.status)}</span>
            <strong>${typeLabel}</strong>
            <span class="font-mono text-xs bg-slate-100 px-2 py-0.5 rounded">${escapeHtml(r.subject)}</span>
          </div>
          <span class="text-xs text-slate-400">${new Date(r.created_at).toLocaleString()}</span>
        </div>
        <p class="text-slate-700">"${escapeHtml(r.message)}"</p>
        ${
          r.status === "pending"
            ? `<div class="flex flex-col sm:flex-row gap-2 pt-1">
                <input id="reply-${r.id}" type="text" value="${r.request_type === "unlock_request" ? "Đồng ý, con học xong rồi nghỉ mắt nhé!" : "Ba mẹ đã kiểm tra lại giúp con."}"
                       class="w-full sm:flex-1 border rounded-lg px-2.5 py-2 sm:py-1.5 text-xs" />
                <div class="grid grid-cols-2 sm:flex gap-2 shrink-0">
                  <button onclick="decideRequest(${r.id}, 'approved', ${r.requested_minutes || 15})" class="bg-emerald-600 hover:bg-emerald-700 text-white px-3 py-2 sm:py-1.5 rounded-lg text-xs font-medium">Duyệt</button>
                  <button onclick="decideRequest(${r.id}, 'rejected', 15)" class="bg-rose-600 hover:bg-rose-700 text-white px-3 py-2 sm:py-1.5 rounded-lg text-xs font-medium">Từ chối</button>
                </div>
              </div>`
            : `<p class="text-xs text-slate-500">Phản hồi phụ huynh: <em>${escapeHtml(r.parent_response || "")}</em></p>`
        }
      </div>`;
    })
    .join("");
}

async function decideRequest(reqId, decision, grantMinutes) {
  const responseMessage = document.getElementById(`reply-${reqId}`)?.value.trim() || "Đã xem xét.";
  try {
    await apiFetch(`/api/v1/requests/${reqId}/decision`, {
      method: "POST",
      body: JSON.stringify({
        decision,
        response_message: responseMessage,
        grant_minutes: grantMinutes,
      }),
    });
    showToast(decision === "approved" ? "Đã duyệt yêu cầu của trẻ!" : "Đã từ chối và gửi phản hồi cho trẻ.");
    refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderAuditLogs(audits) {
  const tbody = document.getElementById("audit-table-body");
  tbody.innerHTML = audits
    .map(
      (a) => `<tr>
        <td class="py-2 px-3 whitespace-nowrap text-slate-500">${new Date(a.created_at).toLocaleString()}</td>
        <td class="py-2 px-3 font-medium">${escapeHtml(a.actor_label)}</td>
        <td class="py-2 px-3 font-mono text-indigo-700">${escapeHtml(a.action)}</td>
        <td class="py-2 px-3 font-mono text-slate-500">${escapeHtml(a.ip_address)}</td>
        <td class="py-2 px-3 font-mono text-[11px] text-slate-600 break-all">${escapeHtml(JSON.stringify(a.new_value || {}))}</td>
      </tr>`
    )
    .join("");

  const mobileCards = document.getElementById("audit-cards-mobile");
  if (mobileCards) {
    mobileCards.innerHTML = audits.length
      ? audits
          .map(
            (a) => `<div class="border rounded-xl p-3 bg-slate-50 space-y-1 text-xs">
              <div class="flex items-center justify-between gap-2">
                <span class="font-mono font-semibold text-indigo-700">${escapeHtml(a.action)}</span>
                <span class="text-[11px] text-slate-400">${new Date(a.created_at).toLocaleString()}</span>
              </div>
              <p class="text-slate-700">Bởi: <strong>${escapeHtml(a.actor_label)}</strong> · IP ${escapeHtml(a.ip_address)}</p>
              <p class="font-mono text-[11px] text-slate-600 break-all bg-white p-2 rounded border">${escapeHtml(JSON.stringify(a.new_value || {}))}</p>
            </div>`
          )
          .join("")
      : `<p class="text-xs text-slate-400">Chưa có nhật ký thay đổi.</p>`;
  }
}

document.addEventListener("DOMContentLoaded", initApp);
