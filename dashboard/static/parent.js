/**
 * OGK Companion Console — Full-Featured Parent Dashboard Controller.
 * Connects to FastAPI `/api/v1/*` with HttpOnly Session Cookie + `X-CSRF-Token`.
 *
 * Modules:
 *  1. Overview & Reports (1d / 7d / 30d switcher, Bar + Donut charts, Today Quota Bar, Top 10, CSV/PDF/Purge)
 *  2. Quota, Monotonic Idle, Warnings, Offline Expiry Policy (M5) & Touch-enabled 7x48 Schedule Matrix
 *  3. Filters: 6 Category Budgets, 220+ Safe Domain Catalog, Blocked & Allowed Domains/Apps (SHA-256), NT6
 *  4. Devices, 8-char Pairing Wizard Modal (+Cert Pin), Live WS Status, Emergency Commands & ACK History
 *  5. Child Requests (NT3 with custom bonus minutes), Live NT2 Events Feed & Filterable Audit Logs (NT5)
 *  6. Network & Security Monitor (TLS/Cert Pin, HMAC-SHA256 Canonical Inspector, Clock Skew M6, NT1)
 *  + Multi-child profile creation modal (`POST /api/v1/children` — 1 parent : n children : m devices)
 */

const state = {
  user: null,
  csrfToken: "",
  children: [],
  activeChildId: null,
  reportDays: 7,
  activeTab: "overview",
  policyEnvelope: null,   // Full SignedPolicyEnvelope { policy, updated_at, signature, signature_alg }
  policy: null,           // PolicyConfigPayload
  catalogDomains: [],
  devices: [],
  recentEvents: [],
  auditLogs: [],
  commandHistory: [],
  networkStatus: null,
  usageChart: null,
  donutChart: null,
  isDraggingGrid: false,
  dragPaintValue: true,
  hasUnsavedSchedule: false,
  autoRefreshEnabled: true,
  autoRefreshTimer: null,
  pairingCountdownTimer: null,
};

const DAY_LABELS = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

const TAB_TITLES = {
  overview: ["Tổng quan & Báo cáo sử dụng", "Thống kê minh bạch theo nguyên tắc tối thiểu dữ liệu NT2"],
  schedule: ["Hạn mức, Ngoại tuyến & Lịch tuần 7×48", "Cấu hình bộ đếm đơn điệu (M6), SafeSearch, DoH và khung giờ dùng máy"],
  filters: ["Bộ lọc Web & Ứng dụng (NT4 & NT6)", "Ngân sách 6 nhóm, kho 220+ tên miền, luật chặn/mở và bảo vệ 111"],
  devices: ["Thiết bị & Lệnh khẩn WebSocket", "Ghép đôi 8 ký tự (NĐ 13/2023), trạng thái Tray UI và lịch sử lệnh ACK"],
  requests: ["Yêu cầu (NT3), Sự kiện (NT2) & Nhật ký (NT5)", "Phản hồi lời nhắn của trẻ, luồng sự kiện và lịch sử kiểm toán minh bạch"],
  network: ["Giám sát Mạng & Bảo mật", "Trạng thái TLS 1.2+, Certificate Pinning, chữ ký HMAC-SHA256 và chống chỉnh đồng hồ"],
};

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

const EVENT_TYPE_BADGE = {
  domain_query: ["bg-sky-100 text-sky-800", "Truy vấn DNS"],
  blocked_domain: ["bg-rose-100 text-rose-800", "Chặn Web"],
  app_start: ["bg-indigo-100 text-indigo-800", "Mở App"],
  app_stop: ["bg-slate-100 text-slate-700", "Đóng App"],
  blocked_app: ["bg-rose-100 text-rose-800", "Chặn App"],
  quota_warning: ["bg-amber-100 text-amber-800", "Nhắc giờ"],
  locked: ["bg-red-100 text-red-800", "Khóa máy"],
  unlock_request: ["bg-amber-100 text-amber-800", "Xin thêm giờ"],
  override_granted: ["bg-emerald-100 text-emerald-800", "Cộng giờ"],
};

// ---------------------------------------------------------------------------
// Helpers & Toast
// ---------------------------------------------------------------------------
function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = `fixed bottom-5 left-4 right-4 sm:left-auto sm:right-5 z-[60] sm:max-w-md rounded-xl px-4 py-3 text-sm font-medium text-white shadow-xl ${
    isError ? "bg-rose-600" : "bg-emerald-600"
  }`;
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), 3800);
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

function formatDateTime(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString("vi-VN");
  } catch {
    return String(iso);
  }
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

function copyTextById(elId) {
  const text = document.getElementById(elId)?.textContent?.trim();
  if (!text) return;
  navigator.clipboard?.writeText(text).then(
    () => showToast("Đã sao chép vào bộ nhớ tạm!"),
    () => showToast("Không thể tự động sao chép, vui lòng bôi đen copy thủ công.", true)
  );
}

function openModal(id) {
  document.getElementById(id)?.classList.remove("hidden");
}

function closeModal(id) {
  document.getElementById(id)?.classList.add("hidden");
  if (id === "modal-pairing") {
    clearInterval(state.pairingCountdownTimer);
  }
}

function toggleMobileSidebar(open) {
  const sb = document.getElementById("sidebar");
  const bd = document.getElementById("sidebar-backdrop");
  if (open) {
    sb.classList.remove("-translate-x-full");
    bd.classList.remove("hidden");
  } else {
    sb.classList.add("-translate-x-full");
    bd.classList.add("hidden");
  }
}

function fillDemoCreds(email, password) {
  document.getElementById("email").value = email;
  document.getElementById("password").value = password;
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

  // Event delegation for 220+ domain catalog actions
  const catalogListEl = document.getElementById("domain-catalog-list");
  if (catalogListEl) {
    catalogListEl.addEventListener("click", async (e) => {
      const btn = e.target.closest("button[data-catalog-action]");
      if (!btn) return;
      const { catalogAction, domain, category } = btn.dataset;
      if (!domain) return;
      if (catalogAction === "quick-block") {
        await quickBlockCatalogDomain(domain, category);
      } else if (catalogAction === "quick-unblock") {
        await quickUnblockDomain(domain);
      } else if (catalogAction === "quick-allow") {
        await quickAllowCatalogDomain(domain, category);
      }
    });
  }

  // Restore session if cookie is valid
  try {
    const me = await apiFetch("/api/v1/auth/me");
    onAuthenticated(me);
  } catch {
    // Stay on login screen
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
  document.getElementById("welcome-title").textContent = data.user.full_name;
  document.getElementById("welcome-email").textContent = data.user.email;
  document.getElementById("user-avatar").textContent = (data.user.full_name || "P").trim()[0].toUpperCase();

  renderChildSelector();
  if (state.activeChildId) {
    refreshAll();
  }
  startAutoRefreshLoop();
}

function renderChildSelector() {
  const sel = document.getElementById("child-select");
  sel.innerHTML = state.children
    .map(
      (c) =>
        `<option value="${c.id}" ${c.id === state.activeChildId ? "selected" : ""}>${escapeHtml(c.display_name)} (${escapeHtml(c.age_group)} tuổi)</option>`
    )
    .join("");
}

async function logout() {
  clearInterval(state.autoRefreshTimer);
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
  state.activeTab = tabName;
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  document.getElementById(`tab-${tabName}`)?.classList.remove("hidden");
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  const [title, sub] = TAB_TITLES[tabName] || ["OGK Console", ""];
  document.getElementById("page-title").textContent = title;
  document.getElementById("page-subtitle").textContent = sub;
  toggleMobileSidebar(false);
}

function switchFilterSubtab(subName) {
  document.querySelectorAll(".fsub-panel").forEach((p) => p.classList.add("hidden"));
  document.getElementById(`fsub-${subName}`)?.classList.remove("hidden");
  document.querySelectorAll(".subtab-btn").forEach((b) => {
    const active = b.dataset.fsub === subName;
    b.classList.toggle("active", active);
    b.classList.toggle("text-slate-700", !active);
  });
}

function setReportDays(days) {
  state.reportDays = days;
  document.querySelectorAll(".range-btn").forEach((b) => {
    const active = Number(b.dataset.days) === days;
    b.classList.toggle("active", active);
    b.classList.toggle("text-slate-600", !active);
  });
  document.getElementById("kpi-days-lbl").textContent = days === 1 ? "Hôm nay" : `${days} ngày`;
  refreshAll();
}

function startAutoRefreshLoop() {
  clearInterval(state.autoRefreshTimer);
  state.autoRefreshTimer = setInterval(() => {
    if (!state.autoRefreshEnabled || !state.activeChildId || document.hidden) return;
    // Do not overwrite unsaved schedule/filter edits while user is actively editing them
    if (["schedule", "filters"].includes(state.activeTab)) return;
    refreshAll({ silent: true });
  }, 10000);
}

function toggleAutoRefresh() {
  state.autoRefreshEnabled = !state.autoRefreshEnabled;
  const dot = document.getElementById("auto-refresh-dot");
  const lbl = document.getElementById("auto-refresh-label");
  if (state.autoRefreshEnabled) {
    dot.className = "w-2 h-2 rounded-full bg-emerald-500 animate-pulse";
    lbl.textContent = "Tự cập nhật: Bật (10s)";
  } else {
    dot.className = "w-2 h-2 rounded-full bg-slate-400";
    lbl.textContent = "Tự cập nhật: Tắt";
  }
}

// ---------------------------------------------------------------------------
// Add New Child Profile Modal (`POST /api/v1/children`)
// ---------------------------------------------------------------------------
function openAddChildModal() {
  document.getElementById("form-add-child").reset();
  openModal("modal-add-child");
}

async function submitAddChild(e) {
  e.preventDefault();
  const displayName = document.getElementById("add-child-name").value.trim();
  const ageGroup = document.getElementById("add-child-age").value;
  const cvEmail = document.getElementById("add-child-email").value.trim();
  const cvPass = document.getElementById("add-child-password").value;

  const payload = { display_name: displayName, age_group: ageGroup };
  if (cvEmail) {
    if (cvPass.length < 10) {
      showToast("Mật khẩu tài khoản trẻ cần tối thiểu 10 ký tự.", true);
      return;
    }
    payload.child_view_email = cvEmail;
    payload.child_view_password = cvPass;
  }

  try {
    const res = await apiFetch("/api/v1/children", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.children.push(res.child);
    state.activeChildId = res.child.id;
    renderChildSelector();
    closeModal("modal-add-child");
    showToast(`Đã tạo hồ sơ "${res.child.display_name}" kèm chính sách v${res.policy_version} đã ký HMAC!`);
    refreshAll();
  } catch (err) {
    showToast(`Không tạo được hồ sơ: ${err.message}`, true);
  }
}

// ---------------------------------------------------------------------------
// Load All Dashboard Data
// ---------------------------------------------------------------------------
async function refreshAll({ silent = false } = {}) {
  if (!state.activeChildId) return;
  const cid = state.activeChildId;
  try {
    const catalogPromise = state.catalogDomains.length
      ? Promise.resolve({ domains: state.catalogDomains })
      : apiFetch("/api/v1/policy/domains/catalog");

    const [summary, policyEnv, devices, reqs, audits, events, cmdHist, netStatus, catalogRes] = await Promise.all([
      apiFetch(`/api/v1/reports/${cid}/summary?days=${state.reportDays}`),
      apiFetch(`/api/v1/policy/${cid}`),
      apiFetch(`/api/v1/enroll/devices/${cid}`),
      apiFetch(`/api/v1/requests/${cid}`),
      apiFetch(`/api/v1/reports/${cid}/audit-logs?limit=80`),
      apiFetch(`/api/v1/reports/${cid}/events?limit=80`).catch(() => []),
      apiFetch(`/api/v1/commands/child/${cid}/history?limit=30`).catch(() => []),
      apiFetch(`/api/v1/reports/${cid}/network-status`).catch(() => null),
      catalogPromise.catch(() => ({ domains: [] })),
    ]);

    const prevMatrix = state.hasUnsavedSchedule ? state.policy?.schedule_matrix : null;
    state.policyEnvelope = policyEnv;
    state.policy = policyEnv.policy;
    if (silent && prevMatrix) {
      state.policy.schedule_matrix = prevMatrix;
    }
    state.devices = devices;
    state.recentEvents = events;
    state.auditLogs = audits;
    state.commandHistory = cmdHist;
    state.networkStatus = netStatus;
    if (Array.isArray(catalogRes?.domains)) {
      state.catalogDomains = catalogRes.domains;
    }

    renderSidebarStatus(devices, policyEnv.policy);
    renderOverview(summary, devices, events, policyEnv.policy);
    if (!silent) {
      renderPolicyForms(state.policy);
      renderCategoryRules(state.policy);
    }
    renderFilters(state.policy);
    renderDomainCatalog();
    renderDevices(devices);
    renderCommandHistory(cmdHist);
    renderRequests(reqs);
    renderRecentEvents();
    renderFilteredAudits();
    renderNetworkSecurity(netStatus, policyEnv);
  } catch (err) {
    if (!silent) showToast(`Không tải được dữ liệu: ${err.message}`, true);
  }
}

function renderSidebarStatus(devices, pol) {
  document.getElementById("policy-ver-badge").textContent = `v${pol.version}`;
  const activeDevs = devices.filter((d) => !d.revoked_at);
  const wsOnline = activeDevs.filter((d) => d.ws_connected).length;
  const badge = document.getElementById("sidebar-ws-badge");
  badge.innerHTML = `<span class="w-2 h-2 rounded-full ${wsOnline > 0 ? "bg-emerald-400" : "bg-slate-500"}"></span> ${wsOnline}/${activeDevs.length} WS online`;
}

// ---------------------------------------------------------------------------
// Panel 1: Overview, Quota Progress & Charts
// ---------------------------------------------------------------------------
function renderOverview(summary, devices, events, pol) {
  const activeDevs = devices.filter((d) => !d.revoked_at);
  const wsOnline = activeDevs.filter((d) => d.ws_connected).length;

  document.getElementById("kpi-duration").textContent = formatDuration(summary.total_duration_sec);
  document.getElementById("kpi-quota-sub").textContent = `Hạn mức ngày thường: ${pol.weekday_quota_minutes}p · Cuối tuần: ${pol.weekend_quota_minutes}p`;
  document.getElementById("kpi-blocked").textContent = summary.total_blocked_events;
  document.getElementById("kpi-requests").textContent = summary.pending_requests_count;
  document.getElementById("kpi-devices").textContent = `${wsOnline} / ${activeDevs.length}`;
  document.getElementById("kpi-ws-sub").textContent = wsOnline > 0 ? "Sẵn sàng nhận lệnh khẩn < 5 giây" : "Chưa có máy kết nối WebSocket";

  // Pending request pill in sidebar
  const pill = document.getElementById("pending-req-pill");
  if (summary.pending_requests_count > 0) {
    pill.textContent = summary.pending_requests_count;
    pill.classList.remove("hidden");
  } else {
    pill.classList.add("hidden");
  }

  // Today Quota Progress Bar (uses highest live quota_used_sec reported across active devices)
  const isWeekend = [0, 6].includes(new Date().getDay());
  const baseLimitMin = isWeekend ? pol.weekend_quota_minutes : pol.weekday_quota_minutes;
  const bonusMin = activeDevs.reduce((acc, d) => Math.max(acc, d.bonus_minutes_today || 0), 0);
  const limitMin = baseLimitMin + bonusMin;
  const usedSec = activeDevs.reduce((acc, d) => Math.max(acc, d.last_quota_used_sec || 0), 0);
  const usedMin = Math.round(usedSec / 60);
  const remainMin = Math.max(0, limitMin - usedMin);
  const pct = limitMin > 0 ? Math.min(100, Math.round((usedMin / limitMin) * 100)) : 0;

  const bonusLabel = bonusMin > 0 ? ` (${baseLimitMin}p + ${bonusMin}p thưởng)` : "";
  document.getElementById("today-quota-desc").textContent =
    activeDevs.length > 0
      ? `Đã dùng ${usedMin} / ${limitMin} phút${bonusLabel} · Còn ${remainMin} phút (${isWeekend ? "Cuối tuần" : "Ngày thường"}).`
      : "Chưa có thiết bị nào đang hoạt động. Bấm '+ Ghép đôi máy trẻ' để kết nối.";
  document.getElementById("today-quota-pct").textContent = `${pct}%`;
  const bar = document.getElementById("today-quota-bar");
  bar.style.width = `${pct}%`;
  bar.className = `h-full rounded-full transition-all duration-300 ${
    pct >= 90 ? "bg-rose-500" : pct >= 70 ? "bg-amber-500" : "bg-indigo-600"
  }`;

  // Bar Chart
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

  // Event Distribution Donut Chart
  const counts = { web: 0, blocked: 0, app: 0, other: 0 };
  for (const ev of events) {
    if (ev.type === "domain_query") counts.web++;
    else if (ev.type === "blocked_domain" || ev.type === "blocked_app") counts.blocked++;
    else if (ev.type === "app_start" || ev.type === "app_stop") counts.app++;
    else counts.other++;
  }
  const hasAny = counts.web + counts.blocked + counts.app + counts.other > 0;
  const dctx = document.getElementById("event-donut-chart");
  if (state.donutChart) state.donutChart.destroy();
  state.donutChart = new Chart(dctx, {
    type: "doughnut",
    data: {
      labels: ["Truy vấn Web", "Lượt bị chặn", "Ứng dụng", "Cảnh báo / Gia hạn"],
      datasets: [
        {
          data: hasAny ? [counts.web, counts.blocked, counts.app, counts.other] : [1],
          backgroundColor: hasAny ? ["#0ea5e9", "#f43f5e", "#4f46e5", "#10b981"] : ["#e2e8f0"],
          borderWidth: 0,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "62%",
      plugins: { legend: { position: "bottom", labels: { boxWidth: 10, font: { size: 11 } } } },
    },
  });

  // Top Apps
  const maxAppSec = Math.max(1, ...(summary.top_apps || []).map((a) => a.total_duration_sec || 1));
  const appsEl = document.getElementById("top-apps-list");
  appsEl.innerHTML = summary.top_apps.length
    ? summary.top_apps
        .map((a) => {
          const w = Math.max(6, Math.round(((a.total_duration_sec || 0) / maxAppSec) * 100));
          return `<div class="space-y-1">
            <div class="flex justify-between items-center gap-2 text-xs">
              <span class="font-mono font-semibold text-slate-800 truncate">${escapeHtml(a.subject)}</span>
              <span class="text-slate-500 shrink-0">${formatDuration(a.total_duration_sec)} · ${a.count} lượt</span>
            </div>
            <div class="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
              <div class="h-full bg-indigo-500 rounded-full" style="width:${w}%"></div>
            </div>
          </div>`;
        })
        .join("")
    : `<p class="text-xs text-slate-400">Chưa có dữ liệu ứng dụng trong khoảng thời gian này.</p>`;

  // Top Domains (with Quick Block button)
  const maxDomCnt = Math.max(1, ...(summary.top_domains || []).map((d) => d.count || 1));
  const blockedSet = new Set((pol.blocked_domains || []).map((r) => r.target.toLowerCase()));
  const domEl = document.getElementById("top-domains-list");
  domEl.innerHTML = summary.top_domains.length
    ? summary.top_domains
        .map((d) => {
          const domLower = d.subject.toLowerCase();
          const w = Math.max(6, Math.round(((d.count || 0) / maxDomCnt) * 100));
          const isNT6 = isProtectedNT6Domain(domLower);
          const isBlocked = blockedSet.has(domLower);
          const badge = isNT6
            ? `<span class="text-[10px] font-semibold bg-amber-100 text-amber-800 px-1.5 py-0.5 rounded">NT6</span>`
            : isBlocked
            ? `<span class="text-[10px] font-semibold bg-rose-100 text-rose-700 px-1.5 py-0.5 rounded">Đã chặn</span>`
            : `<button type="button" onclick="quickBlockCatalogDomain('${escapeHtml(domLower)}','uncategorized')" class="text-[10px] font-semibold text-rose-600 hover:underline">Chặn nhanh</button>`;
          return `<div class="space-y-1">
            <div class="flex justify-between items-center gap-2 text-xs">
              <span class="font-mono font-semibold text-slate-800 truncate">${escapeHtml(d.subject)}</span>
              <span class="flex items-center gap-2 shrink-0 text-slate-500">${d.count} lượt ${badge}</span>
            </div>
            <div class="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
              <div class="h-full bg-sky-500 rounded-full" style="width:${w}%"></div>
            </div>
          </div>`;
        })
        .join("")
    : `<p class="text-xs text-slate-400">Chưa có dữ liệu tên miền trong khoảng thời gian này.</p>`;
}

function exportReport(format) {
  window.open(`/api/v1/reports/${state.activeChildId}/export?format=${format}&days=${state.reportDays}`, "_blank");
}

async function purgeAllData() {
  if (!confirm("Bạn chắc chắn muốn XÓA TOÀN BỘ lịch sử hoạt động của con trên máy chủ và gửi lệnh xóa cache về máy trẻ?")) {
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
// Panel 2: Quota, Monotonic Idle, Offline Policy & 7x48 Schedule Matrix
// ---------------------------------------------------------------------------
function renderPolicyForms(pol) {
  document.getElementById("inp-weekday-quota").value = pol.weekday_quota_minutes;
  document.getElementById("inp-weekend-quota").value = pol.weekend_quota_minutes;
  document.getElementById("inp-grace-sec").value = pol.grace_period_seconds;
  document.getElementById("inp-idle-sec").value = pol.idle_timeout_seconds ?? 300;
  document.getElementById("inp-warnings").value = (pol.warning_thresholds_minutes || [10, 5, 1]).join(", ");
  document.getElementById("chk-safesearch").checked = !!pol.enforce_safesearch;
  document.getElementById("chk-doh").checked = !!pol.block_doh_endpoints;
  document.getElementById("inp-offline-days").value = pol.offline_expiry_days ?? 7;
  document.getElementById("sel-offline-mode").value = pol.offline_expiry_mode || "fail_open_with_education_only";
  renderScheduleGrid(pol.schedule_matrix);
}

function renderScheduleGrid(matrix) {
  const table = document.getElementById("schedule-grid");
  let headerHtml = `<thead><tr><th class="pr-2 text-left sticky left-0 bg-white z-10 text-slate-500">Ngày</th>`;
  for (let h = 0; h < 24; h++) {
    headerHtml += `<th colspan="2" class="text-center text-slate-400 font-normal border-l border-slate-200">${String(h).padStart(2, "0")}</th>`;
  }
  headerHtml += `<th class="pl-2 text-right text-slate-400 font-normal">Tổng</th></tr></thead><tbody>`;

  for (let d = 0; d < 7; d++) {
    const allowedSlots = matrix[d].filter(Boolean).length;
    const hoursLabel = `${(allowedSlots * 0.5).toFixed(1).replace(".0", "")}h`;
    headerHtml += `<tr><td class="pr-2 font-bold text-slate-600 sticky left-0 bg-white z-10">${DAY_LABELS[d]}</td>`;
    for (let s = 0; s < 48; s++) {
      const allowed = !!matrix[d][s];
      const cls = allowed ? "bg-emerald-400 hover:bg-emerald-500" : "bg-slate-200 hover:bg-slate-300";
      headerHtml += `<td class="slot-cell border border-white ${cls}" data-d="${d}" data-s="${s}" title="${DAY_LABELS[d]} ${String(Math.floor(s / 2)).padStart(2, "0")}:${s % 2 ? "30" : "00"}"></td>`;
    }
    headerHtml += `<td id="day-sum-${d}" class="pl-2 text-right font-mono text-[10px] text-slate-500">${hoursLabel}</td></tr>`;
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
    cell.addEventListener(
      "touchstart",
      (e) => {
        const d = Number(cell.dataset.d);
        const s = Number(cell.dataset.s);
        state.isDraggingGrid = true;
        state.dragPaintValue = !state.policy.schedule_matrix[d][s];
        paintCell(cell, d, s, state.dragPaintValue);
        if (e.cancelable) e.preventDefault();
      },
      { passive: false }
    );
  });

  if (!table.dataset.touchBound) {
    table.dataset.touchBound = "1";
    table.addEventListener(
      "touchmove",
      (e) => {
        if (!state.isDraggingGrid || !e.touches.length) return;
        const t = e.touches[0];
        const target = document.elementFromPoint(t.clientX, t.clientY);
        if (target && target.classList.contains("slot-cell")) {
          paintCell(target, Number(target.dataset.d), Number(target.dataset.s), state.dragPaintValue);
        }
        if (e.cancelable) e.preventDefault();
      },
      { passive: false }
    );
  }
}

function paintCell(cell, d, s, val) {
  state.hasUnsavedSchedule = true;
  state.policy.schedule_matrix[d][s] = val;
  cell.className = `slot-cell border border-white ${
    val ? "bg-emerald-400 hover:bg-emerald-500" : "bg-slate-200 hover:bg-slate-300"
  }`;
  const sumEl = document.getElementById(`day-sum-${d}`);
  if (sumEl) {
    const allowedSlots = state.policy.schedule_matrix[d].filter(Boolean).length;
    sumEl.textContent = `${(allowedSlots * 0.5).toFixed(1).replace(".0", "")}h`;
  }
}

function setQuickQuota(minutes) {
  const wd = document.getElementById("inp-weekday-quota");
  const we = document.getElementById("inp-weekend-quota");
  if (wd) wd.value = minutes;
  if (we) we.value = Math.max(minutes, Math.round(minutes * 1.3));
  savePolicy(`Đặt nhanh hạn mức ${minutes} phút/ngày`);
}

function applyPresetSchedule(kind) {
  if (!state.policy) return;
  state.hasUnsavedSchedule = true;
  state.policy.schedule_matrix = Array.from({ length: 7 }, () =>
    Array.from({ length: 48 }, (_, slot) => {
      if (kind === "all") return true;
      if (kind === "evening") return slot >= 36 && slot < 42;
      return slot >= 14 && slot < 42;
    })
  );
  renderScheduleGrid(state.policy.schedule_matrix);
}

// ---------------------------------------------------------------------------
// Panel 3: Category Budgets, 220+ Catalog, Blocked & Allowed Rules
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
    const limitVal = isBlocked ? 0 : rule.daily_limit_minutes ?? (meta.defaultLimit ?? 30);

    return `
      <div class="border border-slate-200 rounded-xl p-3.5 bg-slate-50/70 space-y-2.5" data-cat-card="${cat}">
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
                   class="w-20 border border-slate-300 rounded-lg px-2 py-1 text-xs bg-white disabled:bg-slate-200 disabled:text-slate-400" />
            <span class="text-slate-500">phút/ngày</span>
          </div>
        </div>

        <div>
          <label class="block text-[11px] font-medium text-slate-600 mb-1">Lý do minh bạch hiển thị cho trẻ (NT4):</label>
          <input type="text" minlength="3" maxlength="300"
                 data-cat-reason="${cat}"
                 value="${escapeHtml(rule.reason || meta.defaultReason)}"
                 class="w-full border border-slate-300 rounded-lg px-2.5 py-1.5 text-xs bg-white" />
        </div>
        <p class="text-[11px] text-slate-400">Đặt bởi: ${escapeHtml(rule.created_by || defaultAuthor)}</p>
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
    const changed = !prev || prev.blocked !== blocked || prev.daily_limit_minutes !== dailyLimit || prev.reason !== reason;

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

function parseWarningThresholds() {
  const raw = document.getElementById("inp-warnings")?.value || "10, 5, 1";
  const parsed = raw
    .split(",")
    .map((x) => parseInt(x.trim(), 10))
    .filter((n) => !Number.isNaN(n) && n >= 1 && n <= 120);
  return parsed.length ? parsed : [10, 5, 1];
}

async function savePolicy(customNote = null) {
  if (!state.policy) return;
  const payload = {
    ...state.policy,
    category_rules: readCategoryRulesFromUI(),
    weekday_quota_minutes: Number(document.getElementById("inp-weekday-quota").value),
    weekend_quota_minutes: Number(document.getElementById("inp-weekend-quota").value),
    grace_period_seconds: Number(document.getElementById("inp-grace-sec").value),
    idle_timeout_seconds: Number(document.getElementById("inp-idle-sec").value || 300),
    warning_thresholds_minutes: parseWarningThresholds(),
    enforce_safesearch: document.getElementById("chk-safesearch").checked,
    block_doh_endpoints: document.getElementById("chk-doh").checked,
    offline_expiry_days: Number(document.getElementById("inp-offline-days").value || 7),
    offline_expiry_mode: document.getElementById("sel-offline-mode").value || "fail_open_with_education_only",
    change_note: customNote || document.getElementById("inp-change-note").value.trim() || "Cập nhật chính sách từ Console",
  };
  delete payload.child_id;
  delete payload.version;

  try {
    const updated = await apiFetch(`/api/v1/policy/${state.activeChildId}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    });
    state.policyEnvelope = updated;
    state.policy = updated.policy;
    state.hasUnsavedSchedule = false;
    document.getElementById("inp-change-note").value = "";
    showToast(`Đã lưu Policy v${updated.policy.version}, ký HMAC-SHA256 và đẩy xuống máy trẻ!`);
    refreshAll();
  } catch (err) {
    showToast(`Lỗi lưu Policy: ${err.message}`, true);
  }
}

function renderDomainCatalog() {
  const listEl = document.getElementById("domain-catalog-list");
  const badgeEl = document.getElementById("catalog-count-badge");
  if (!listEl || !badgeEl) return;

  const allDomains = state.catalogDomains || [];
  if (!allDomains.length) {
    badgeEl.textContent = "0 tên miền";
    listEl.innerHTML = `<p class="p-4 text-xs text-slate-400">Chưa có dữ liệu kho tên miền từ Server.</p>`;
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
    listEl.innerHTML = `<p class="p-4 text-xs text-slate-400">Không tìm thấy tên miền khớp "${escapeHtml(query)}".</p>`;
    return;
  }

  const blockedSet = new Set((state.policy?.blocked_domains || []).map((r) => r.target.toLowerCase()));
  const allowedSet = new Set((state.policy?.allowed_domains || []).map((r) => r.target.toLowerCase()));

  listEl.innerHTML = visible
    .map((item) => {
      const domLower = item.domain.toLowerCase();
      const catMeta = CATEGORY_META[item.category] || CATEGORY_META.uncategorized;
      const isNT6 = !!item.is_emergency_whitelist || isProtectedNT6Domain(domLower);
      const isBlocked = blockedSet.has(domLower);
      const isAllowed = allowedSet.has(domLower);

      const extraTags = [
        item.is_doh_endpoint ? `<span class="px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 text-[10px] font-medium">DoH</span>` : "",
        item.is_doh_canary ? `<span class="px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 text-[10px] font-medium">Canary</span>` : "",
        isNT6 ? `<span class="px-1.5 py-0.5 rounded bg-amber-100 text-amber-900 text-[10px] font-semibold">NT6 Miễn chặn</span>` : "",
        isBlocked ? `<span class="px-1.5 py-0.5 rounded bg-rose-100 text-rose-800 text-[10px] font-semibold">Đang chặn</span>` : "",
        isAllowed ? `<span class="px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-800 text-[10px] font-semibold">Ưu tiên mở</span>` : "",
      ].join("");

      const actionButtons = isNT6
        ? `<span class="text-[11px] text-amber-700 font-medium px-2">Luôn mở</span>`
        : `
          ${
            isAllowed
              ? ""
              : `<button type="button" data-catalog-action="quick-allow" data-domain="${escapeHtml(domLower)}" data-category="${escapeHtml(item.category)}"
                         class="bg-emerald-50 hover:bg-emerald-100 text-emerald-700 px-2.5 py-1 rounded-lg text-[11px] font-medium">Ưu tiên mở</button>`
          }
          ${
            isBlocked
              ? `<button type="button" data-catalog-action="quick-unblock" data-domain="${escapeHtml(domLower)}" data-category="${escapeHtml(item.category)}"
                         class="bg-slate-200 hover:bg-slate-300 text-slate-700 px-2.5 py-1 rounded-lg text-[11px] font-medium">Gỡ chặn</button>`
              : `<button type="button" data-catalog-action="quick-block" data-domain="${escapeHtml(domLower)}" data-category="${escapeHtml(item.category)}"
                         class="bg-rose-600 hover:bg-rose-700 text-white px-2.5 py-1 rounded-lg text-[11px] font-semibold">Chặn nhanh</button>`
          }
        `;

      return `
        <div class="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-white hover:bg-slate-50">
          <div class="flex flex-wrap items-center gap-1.5 min-w-0">
            <span class="font-mono text-xs font-semibold text-slate-800 break-all">${escapeHtml(domLower)}</span>
            <span class="px-2 py-0.5 rounded-full text-[10px] font-medium ${catMeta.badge}">${escapeHtml(catMeta.label)}</span>
            ${extraTags}
          </div>
          <div class="flex items-center gap-1.5 shrink-0">${actionButtons}</div>
        </div>
      `;
    })
    .join("");
}

function defaultReasonForCategory(category) {
  const meta = CATEGORY_META[category];
  return meta ? `Thuộc nhóm "${meta.label}" — phụ huynh tạm khóa để giữ tập trung học tập.` : "Tạm khóa theo quy định gia đình (NT4).";
}

function isDomainInBlockedCategory(domain) {
  const dom = (domain || "").toLowerCase().replace(/\.$/, "");
  if (!dom || !state.policy) return false;
  const blockedCats = new Set(
    (state.policy.category_rules || []).filter((c) => c.blocked).map((c) => c.category)
  );
  if (!blockedCats.size) return false;
  const parts = dom.split(".");
  for (let i = 0; i < parts.length; i++) {
    const cand = parts.slice(i).join(".");
    const hit = (state.catalog || []).find((x) => x.domain.toLowerCase() === cand);
    if (hit && blockedCats.has(hit.category)) return true;
  }
  return false;
}

async function quickBlockCatalogDomain(domain, category) {
  if (!state.policy) return;
  const domLower = domain.toLowerCase();
  if (isProtectedNT6Domain(domLower)) {
    showToast(`Không thể chặn ${domLower} vì thuộc danh sách an toàn NT6.`, true);
    return;
  }
  // Remove from allowed_domains so the new block rule is not overridden
  state.policy.allowed_domains = (state.policy.allowed_domains || []).filter(
    (r) => r.target.toLowerCase() !== domLower
  );
  if (state.policy.blocked_domains.some((r) => r.target.toLowerCase() === domLower)) {
    showToast(`${domLower} đã có trong danh sách chặn.`);
    return;
  }
  const customQuick = document.getElementById("catalog-quick-reason")?.value.trim() || "";
  const reason = customQuick.length >= 3 ? customQuick : defaultReasonForCategory(category);
  const createdBy = state.user?.full_name || state.user?.email || "Phụ huynh";
  state.policy.blocked_domains.push({ target: domLower, reason, created_by: createdBy });
  await savePolicy(`Chặn tên miền: ${domLower}`);
}

async function quickAllowCatalogDomain(domain, category) {
  if (!state.policy) return;
  const domLower = domain.toLowerCase();
  state.policy.blocked_domains = (state.policy.blocked_domains || []).filter(
    (r) => r.target.toLowerCase() !== domLower
  );
  if (!state.policy.allowed_domains.some((r) => r.target.toLowerCase() === domLower)) {
    const createdBy = state.user?.full_name || state.user?.email || "Phụ huynh";
    state.policy.allowed_domains.push({
      target: domLower,
      reason: `Phụ huynh mở ưu tiên phục vụ học tập (${category}).`,
      created_by: createdBy,
    });
  }
  await savePolicy(`Mở ưu tiên tên miền: ${domLower}`);
}

async function quickUnblockDomain(domain) {
  if (!state.policy) return;
  const domLower = domain.toLowerCase();
  const idx = state.policy.blocked_domains.findIndex((r) => r.target.toLowerCase() === domLower);
  if (idx === -1) return;
  state.policy.blocked_domains.splice(idx, 1);
  if (
    isDomainInBlockedCategory(domLower) &&
    !state.policy.allowed_domains.some((r) => r.target.toLowerCase() === domLower)
  ) {
    const createdBy = state.user?.full_name || state.user?.email || "Phụ huynh";
    state.policy.allowed_domains.push({
      target: domLower,
      reason: "Mở ngoại lệ khi phụ huynh gỡ chặn khỏi danh sách.",
      created_by: createdBy,
    });
  }
  await savePolicy(`Gỡ chặn tên miền: ${domLower}`);
}

function renderRuleList(containerId, countId, list, kind, emptyMsg) {
  const el = document.getElementById(containerId);
  const cnt = document.getElementById(countId);
  if (cnt) cnt.textContent = String((list || []).length);
  if (!el) return;
  el.innerHTML = (list || []).length
    ? list
        .map(
          (item, idx) => `<div class="py-2.5 flex items-start justify-between gap-2">
            <div class="min-w-0">
              <p class="font-mono font-semibold text-xs text-slate-800 break-all">${escapeHtml(item.target)}</p>
              ${item.sha256 ? `<p class="font-mono text-[10px] text-slate-400 break-all">SHA-256: ${escapeHtml(item.sha256)}</p>` : ""}
              <p class="text-xs text-slate-600 mt-0.5">Lý do (NT4): ${escapeHtml(item.reason)}</p>
              <p class="text-[11px] text-slate-400">Đặt bởi: ${escapeHtml(item.created_by)}</p>
            </div>
            <button type="button" onclick="removeRule('${kind}', ${idx})" class="text-xs text-rose-600 hover:underline shrink-0 px-2 py-1">Gỡ</button>
          </div>`
        )
        .join("")
    : `<p class="text-xs text-slate-400 py-2">${emptyMsg}</p>`;
}

function renderFilters(pol) {
  renderRuleList("blocked-domains-list", "blocked-domains-count", pol.blocked_domains, "blocked_domain", "Chưa có tên miền bị chặn riêng.");
  renderRuleList("allowed-domains-list", "allowed-domains-count", pol.allowed_domains, "allowed_domain", "Chưa có tên miền ưu tiên mở.");
  renderRuleList("blocked-apps-list", "blocked-apps-count", pol.blocked_apps, "blocked_app", "Chưa có ứng dụng nào bị chặn.");
  renderRuleList("allowed-apps-list", "allowed-apps-count", pol.allowed_apps, "allowed_app", "Chưa có ứng dụng ưu tiên cho phép.");

  document.getElementById("nt6-whitelist-badges").innerHTML = (pol.whitelist_emergency || [])
    .map((d) => `<span class="bg-amber-100 text-amber-900 px-2.5 py-0.5 rounded-lg font-mono text-xs font-medium">${escapeHtml(d)}</span>`)
    .join("");
}

async function addRule(e, kind) {
  e.preventDefault();
  if (!state.policy) return;
  const createdBy = state.user.full_name || state.user.email;

  if (kind === "blocked_domain") {
    const target = document.getElementById("new-domain-target").value.trim().toLowerCase();
    const reason = document.getElementById("new-domain-reason").value.trim();
    state.policy.allowed_domains = (state.policy.allowed_domains || []).filter(
      (r) => r.target.toLowerCase() !== target
    );
    if (!state.policy.blocked_domains.some((r) => r.target.toLowerCase() === target)) {
      state.policy.blocked_domains.push({ target, reason, created_by: createdBy });
    }
    document.getElementById("new-domain-target").value = "";
    document.getElementById("new-domain-reason").value = "";
    await savePolicy(`Chặn tên miền: ${target}`);
  } else if (kind === "allowed_domain") {
    const target = document.getElementById("new-allow-domain-target").value.trim().toLowerCase();
    const reason = document.getElementById("new-allow-domain-reason").value.trim();
    state.policy.blocked_domains = (state.policy.blocked_domains || []).filter(
      (r) => r.target.toLowerCase() !== target
    );
    if (!state.policy.allowed_domains.some((r) => r.target.toLowerCase() === target)) {
      state.policy.allowed_domains.push({ target, reason, created_by: createdBy });
    }
    document.getElementById("new-allow-domain-target").value = "";
    document.getElementById("new-allow-domain-reason").value = "";
    await savePolicy(`Mở ưu tiên tên miền: ${target}`);
  } else if (kind === "blocked_app") {
    const target = document.getElementById("new-app-target").value.trim().toLowerCase();
    const sha256 = document.getElementById("new-app-sha256").value.trim().toLowerCase() || null;
    const reason = document.getElementById("new-app-reason").value.trim();
    state.policy.blocked_apps.push({ target, sha256, reason, created_by: createdBy });
    document.getElementById("new-app-target").value = "";
    document.getElementById("new-app-sha256").value = "";
    document.getElementById("new-app-reason").value = "";
    await savePolicy(`Chặn ứng dụng: ${target}`);
  } else if (kind === "allowed_app") {
    const target = document.getElementById("new-allow-app-target").value.trim().toLowerCase();
    const reason = document.getElementById("new-allow-app-reason").value.trim();
    state.policy.allowed_apps.push({ target, reason, created_by: createdBy });
    document.getElementById("new-allow-app-target").value = "";
    document.getElementById("new-allow-app-reason").value = "";
    await savePolicy(`Cho phép ứng dụng: ${target}`);
  }
}

async function removeRule(kind, index) {
  if (!state.policy) return;
  const map = {
    blocked_domain: ["blocked_domains", "Gỡ chặn tên miền"],
    allowed_domain: ["allowed_domains", "Gỡ tên miền ưu tiên"],
    blocked_app: ["blocked_apps", "Gỡ chặn ứng dụng"],
    allowed_app: ["allowed_apps", "Gỡ ứng dụng cho phép"],
  };
  const [key, label] = map[kind] || [];
  if (!key) return;
  const removed = state.policy[key].splice(index, 1)[0];
  if (kind === "blocked_domain" && removed?.target) {
    const domLower = removed.target.toLowerCase();
    if (
      isDomainInBlockedCategory(domLower) &&
      !state.policy.allowed_domains.some((r) => r.target.toLowerCase() === domLower)
    ) {
      const createdBy = state.user?.full_name || state.user?.email || "Phụ huynh";
      state.policy.allowed_domains.push({
        target: domLower,
        reason: "Mở ngoại lệ khi phụ huynh gỡ chặn khỏi danh sách.",
        created_by: createdBy,
      });
    }
  }
  await savePolicy(`${label}: ${removed?.target || ""}`);
}

// ---------------------------------------------------------------------------
// Panel 4: Devices, Pairing Wizard Modal, Emergency Commands & ACK History
// ---------------------------------------------------------------------------
async function createPairingCode(showModalWizard = true) {
  try {
    const data = await apiFetch("/api/v1/enroll/code", {
      method: "POST",
      body: JSON.stringify({ child_id: state.activeChildId }),
    });
    const serverOrigin = window.location.origin;
    const pinArg = data.cert_pin_sha256 ? ` --cert-pin ${data.cert_pin_sha256}` : "";
    const activeChild = state.children.find((c) => c.id === state.activeChildId);
    const childNameArg = activeChild ? ` --child-name "${activeChild.display_name}"` : "";

    const enrollCmd = `.\\.venv\\Scripts\\python.exe -m agent.service.windows_service --server ${serverOrigin}${pinArg} --enroll ${data.code}${childNameArg}`;
    const runCmd = `.\\.venv\\Scripts\\python.exe -m agent.service.windows_service --server ${serverOrigin}${pinArg} --foreground --with-tray`;

    document.getElementById("modal-pair-code").textContent = data.code;
    document.getElementById("modal-cmd-enroll").textContent = enrollCmd;
    document.getElementById("modal-cmd-run").textContent = runCmd;

    // 10-minute live countdown
    const expiresMs = new Date(data.expires_at).getTime();
    clearInterval(state.pairingCountdownTimer);
    const updateTick = () => {
      const remainSec = Math.max(0, Math.floor((expiresMs - Date.now()) / 1000));
      const m = String(Math.floor(remainSec / 60)).padStart(2, "0");
      const s = String(remainSec % 60).padStart(2, "0");
      document.getElementById("modal-pair-countdown").textContent = remainSec > 0 ? `${m}:${s}` : "Hết hạn";
      if (remainSec <= 0) clearInterval(state.pairingCountdownTimer);
    };
    updateTick();
    state.pairingCountdownTimer = setInterval(updateTick, 1000);

    if (showModalWizard) openModal("modal-pairing");
    showToast(`Đã tạo mã ghép đôi ${data.code} (hiệu lực 10 phút).`);
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderDevices(devices) {
  const el = document.getElementById("devices-list");
  if (!devices.length) {
    el.innerHTML = `<div class="text-center py-8 bg-slate-50 rounded-xl border border-dashed border-slate-200">
      <p class="text-sm font-medium text-slate-600">Chưa có thiết bị Windows nào được ghép đôi.</p>
      <p class="text-xs text-slate-400 mt-1">Bấm "+ Tạo mã ghép đôi 8 ký tự" ở trên để kết nối máy tính của trẻ.</p>
    </div>`;
    return;
  }

  el.innerHTML = devices
    .map((d) => {
      const revoked = !!d.revoked_at;
      const wsBadge = revoked
        ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-200 text-slate-600">Đã thu hồi</span>`
        : d.ws_connected
        ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-100 text-emerald-800"><span class="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>WebSocket Online</span>`
        : `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 text-slate-600"><span class="w-1.5 h-1.5 rounded-full bg-slate-400"></span>Offline (chờ Heartbeat)</span>`;

      const trayBadge = d.tray_visible
        ? `<span class="text-emerald-700 font-semibold">Đang hiện (NT1)</span>`
        : `<span class="text-rose-600 font-semibold">Cảnh báo ẩn!</span>`;

      const latestCtrlCmd = (state.commandHistory || []).find(
        (c) => c.device_id === d.id && ["PAUSE_2H", "LOCK_NOW", "UNLOCK_NOW"].includes(c.command)
      );
      const isPaused2h =
        !revoked &&
        latestCtrlCmd &&
        latestCtrlCmd.command === "PAUSE_2H" &&
        Date.now() - new Date(latestCtrlCmd.created_at).getTime() < 2 * 3600 * 1000;

      const pauseBadge = isPaused2h
        ? `<span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-amber-100 text-amber-800">Đang mượn máy (tắt lọc 2h)</span>`
        : "";

      const pauseBtn = isPaused2h
        ? `<button type="button" onclick="sendCommand('${d.id}', 'UNLOCK_NOW', 'Phụ huynh trả máy, hủy chế độ mượn 2h và bật lại lọc')" class="bg-teal-600 hover:bg-teal-700 text-white px-3 py-1.5 rounded-xl text-xs font-semibold">Hủy mượn 2h (Bật lại lọc)</button>`
        : `<button type="button" onclick="sendCommand('${d.id}', 'PAUSE_2H')" title="Tạm dừng mọi kiểm soát/chặn trong 2 giờ (khi phụ huynh mượn máy tính của con)" class="bg-amber-500 hover:bg-amber-600 text-white px-3 py-1.5 rounded-xl text-xs font-semibold">Tạm dừng lọc 2h</button>`;

      return `<div class="border rounded-2xl p-4 ${revoked ? "bg-slate-50 opacity-70 border-slate-200" : "bg-white border-slate-200"} flex flex-col xl:flex-row xl:items-center justify-between gap-3.5">
        <div class="min-w-0 space-y-1">
          <div class="flex flex-wrap items-center gap-2">
            <p class="font-bold text-slate-900 text-sm">${escapeHtml(d.device_name)}</p>
            <code class="text-[11px] text-slate-400 bg-slate-100 px-1.5 py-0.5 rounded">${escapeHtml(d.id)}</code>
            ${wsBadge}
            ${pauseBadge}
          </div>
          <p class="text-xs text-slate-500">
            ${escapeHtml(d.os_version)} · Policy <strong>v${d.last_policy_version}</strong> · Dùng hôm nay: <strong>${formatDuration(d.last_quota_used_sec)}</strong>${d.bonus_minutes_today > 0 ? ` <span class="text-emerald-700 font-semibold">(+${d.bonus_minutes_today}p thưởng)</span>` : ""} · Tray UI: ${trayBadge}
          </p>
          <p class="text-[11px] text-slate-400">Nhịp tim gần nhất: ${formatDateTime(d.last_heartbeat_at)}</p>
        </div>

        ${
          revoked
            ? `<span class="text-xs bg-slate-200 text-slate-600 px-3 py-1.5 rounded-xl font-medium self-start xl:self-center">Đã thu hồi (${formatDateTime(d.revoked_at)})</span>`
            : `<div class="flex flex-wrap gap-1.5">
                <button type="button" onclick="sendCommand('${d.id}', 'LOCK_NOW')" class="bg-rose-600 hover:bg-rose-700 text-white px-3 py-1.5 rounded-xl text-xs font-semibold">Khóa ngay</button>
                <button type="button" onclick="sendCommand('${d.id}', 'UNLOCK_NOW')" class="bg-emerald-600 hover:bg-emerald-700 text-white px-3 py-1.5 rounded-xl text-xs font-semibold">Mở khóa</button>
                <button type="button" onclick="sendCommand('${d.id}', 'ADD_15M')" class="bg-indigo-600 hover:bg-indigo-700 text-white px-3 py-1.5 rounded-xl text-xs font-semibold">+15 phút</button>
                ${pauseBtn}
                <button type="button" onclick="sendCommand('${d.id}', 'SYNC_POLICY')" class="bg-sky-600 hover:bg-sky-700 text-white px-3 py-1.5 rounded-xl text-xs font-semibold">Đồng bộ</button>
                <button type="button" onclick="revokeDevice('${d.id}')" class="bg-slate-100 hover:bg-slate-200 text-slate-700 px-3 py-1.5 rounded-xl text-xs font-medium">Thu hồi</button>
              </div>`
        }
      </div>`;
    })
    .join("");
}

function renderCommandHistory(rows) {
  const tbody = document.getElementById("command-history-body");
  if (!tbody) return;
  if (!rows || !rows.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-4 px-3 text-center text-slate-400">Chưa có lệnh khẩn nào được gửi.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map((r) => {
      let statusBadge = `<span class="px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 font-semibold text-[11px]">Hàng đợi (chờ Heartbeat)</span>`;
      if (r.acked_at) {
        const ms = Math.max(0, new Date(r.acked_at).getTime() - new Date(r.created_at).getTime());
        const lat = ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)}s`;
        statusBadge = `<span class="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 font-semibold text-[11px]">Đã thực thi (ACK · ${lat})</span>`;
      } else if (r.delivered_at) {
        statusBadge = `<span class="px-2 py-0.5 rounded-full bg-sky-100 text-sky-800 font-semibold text-[11px]">Đã đẩy qua WebSocket</span>`;
      }
      return `<tr class="hover:bg-slate-50">
        <td class="py-2.5 px-3 whitespace-nowrap text-slate-500">${formatDateTime(r.created_at)}</td>
        <td class="py-2.5 px-3 font-medium text-slate-800">${escapeHtml(r.device_name)}</td>
        <td class="py-2.5 px-3 font-mono font-semibold text-indigo-700">${escapeHtml(r.command)}</td>
        <td class="py-2.5 px-3 text-slate-600">${escapeHtml(r.issued_by)}</td>
        <td class="py-2.5 px-3">${statusBadge}</td>
      </tr>`;
    })
    .join("");
}

async function sendCommand(deviceId, command, customReason = null) {
  const payload =
    command === "ADD_15M"
      ? { minutes: 15 }
      : { reason: customReason || "Lệnh khẩn từ Phụ huynh" };
  try {
    const res = await apiFetch(`/api/v1/commands/${deviceId}`, {
      method: "POST",
      body: JSON.stringify({ command, payload }),
    });
    showToast(
      res.delivered_via_ws
        ? `Đã đẩy lệnh ${command} tức thời qua WebSocket (< 5s)!`
        : `Đã xếp hàng lệnh ${command} (Agent sẽ nhận ở nhịp tim kế tiếp).`
    );
    refreshAll({ silent: true });
  } catch (err) {
    showToast(err.message, true);
  }
}

async function revokeDevice(deviceId) {
  if (!confirm("Thu hồi thiết bị này? Agent sẽ tự động dừng lọc và trả DNS Wi-Fi về tự động.")) return;
  try {
    await apiFetch(`/api/v1/enroll/devices/${deviceId}`, { method: "DELETE" });
    showToast("Đã thu hồi thiết bị và gửi lệnh REVOKED về máy trẻ.");
    refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

// ---------------------------------------------------------------------------
// Panel 5: Child Requests (NT3), Live NT2 Events & Filterable Audit Logs (NT5)
// ---------------------------------------------------------------------------
function renderRequests(reqs) {
  const el = document.getElementById("requests-list");
  if (!reqs.length) {
    el.innerHTML = `<p class="text-xs text-slate-400">Chưa có yêu cầu nào từ trẻ.</p>`;
    return;
  }
  el.innerHTML = reqs
    .map((r) => {
      const badgeCls =
        r.status === "approved"
          ? "bg-emerald-100 text-emerald-800"
          : r.status === "rejected"
          ? "bg-rose-100 text-rose-800"
          : "bg-amber-100 text-amber-800";
      const typeLabel = r.request_type === "unlock_request" ? "Xin thêm giờ" : "Báo chặn nhầm";
      const isUnlock = r.request_type === "unlock_request";
      const devBadge = r.device_name
        ? `<span class="px-2 py-0.5 rounded-md bg-sky-50 text-sky-800 border border-sky-200 font-mono text-[11px] font-semibold">Máy: ${escapeHtml(r.device_name)}</span>`
        : "";
      return `<div class="border border-slate-200 rounded-2xl p-4 space-y-2.5 bg-slate-50/40">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-2 text-xs">
            <span class="px-2.5 py-0.5 rounded-full font-semibold ${badgeCls}">${escapeHtml(r.status)}</span>
            <strong class="text-slate-800">${typeLabel}</strong>
            <code class="bg-white border border-slate-200 px-1.5 py-0.5 rounded">${escapeHtml(r.subject)}</code>
            ${devBadge}
          </div>
          <span class="text-[11px] text-slate-400">${formatDateTime(r.created_at)}</span>
        </div>
        <p class="text-sm text-slate-800 italic">"${escapeHtml(r.message)}"</p>
        ${
          r.status === "pending"
            ? `<div class="flex flex-col sm:flex-row gap-2 pt-1">
                <input id="resp-${r.id}" type="text" value="${isUnlock ? "Đồng ý, con học xong rồi nghỉ mắt nhé!" : "Ba mẹ đã kiểm tra lại giúp con."}"
                       class="flex-1 border border-slate-300 rounded-xl px-3 py-2 text-xs bg-white" />
                ${
                  isUnlock
                    ? `<select id="mins-${r.id}" class="border border-slate-300 rounded-xl px-2.5 py-2 text-xs bg-white">
                         <option value="15">+15 phút</option>
                         <option value="30">+30 phút</option>
                         <option value="45">+45 phút</option>
                       </select>`
                    : ""
                }
                <div class="flex gap-1.5">
                  <button type="button" onclick="decideRequest(${r.id}, 'approved', ${isUnlock})" class="bg-emerald-600 hover:bg-emerald-700 text-white px-3.5 py-2 rounded-xl text-xs font-semibold">Duyệt</button>
                  <button type="button" onclick="decideRequest(${r.id}, 'rejected', ${isUnlock})" class="bg-rose-600 hover:bg-rose-700 text-white px-3.5 py-2 rounded-xl text-xs font-semibold">Từ chối</button>
                </div>
              </div>`
            : `<p class="text-xs text-slate-500">Phản hồi của phụ huynh: <strong>${escapeHtml(r.parent_response || "")}</strong></p>`
        }
      </div>`;
    })
    .join("");
}

async function decideRequest(reqId, decision, isUnlock) {
  const msg = document.getElementById(`resp-${reqId}`)?.value || "";
  const grantMins = isUnlock ? Number(document.getElementById(`mins-${reqId}`)?.value || 15) : null;
  try {
    await apiFetch(`/api/v1/requests/${reqId}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, response_message: msg, grant_minutes: decision === "approved" ? grantMins : null }),
    });
    showToast(decision === "approved" ? "Đã duyệt yêu cầu và gửi phản hồi xuống máy trẻ!" : "Đã gửi phản hồi từ chối.");
    refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderRecentEvents() {
  const tbody = document.getElementById("recent-events-body");
  if (!tbody) return;
  const filterType = document.getElementById("events-type-filter")?.value || "";
  const rows = (state.recentEvents || []).filter((e) => !filterType || e.type === filterType);

  if (!rows.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="py-4 px-3 text-center text-slate-400">Chưa có sự kiện nào phù hợp bộ lọc.</td></tr>`;
    return;
  }

  tbody.innerHTML = rows
    .slice(0, 60)
    .map((e) => {
      const [cls, lbl] = EVENT_TYPE_BADGE[e.type] || ["bg-slate-100 text-slate-700", e.type];
      return `<tr class="hover:bg-slate-50">
        <td class="py-2 px-3 whitespace-nowrap text-slate-500">${formatDateTime(e.ts)}</td>
        <td class="py-2 px-3"><span class="px-2 py-0.5 rounded-full text-[11px] font-semibold ${cls}">${escapeHtml(lbl)}</span></td>
        <td class="py-2 px-3 font-mono font-semibold text-slate-800">${escapeHtml(e.subject)}</td>
        <td class="py-2 px-3 text-slate-600">${e.duration_sec ? `${e.duration_sec}s` : "—"}</td>
        <td class="py-2 px-3 font-mono text-slate-400">${e.policy_id ? `v${e.policy_id}` : "—"}</td>
      </tr>`;
    })
    .join("");
}

function renderFilteredAudits() {
  const filterPrefix = document.getElementById("audit-action-filter")?.value || "";
  const audits = (state.auditLogs || []).filter((a) => !filterPrefix || a.action.includes(filterPrefix));

  const tbody = document.getElementById("audit-table-body");
  const mobileEl = document.getElementById("audit-cards-mobile");

  if (!audits.length) {
    if (tbody) tbody.innerHTML = `<tr><td colspan="5" class="py-4 px-3 text-center text-slate-400">Không có dòng nhật ký phù hợp.</td></tr>`;
    if (mobileEl) mobileEl.innerHTML = `<p class="text-xs text-slate-400">Không có dòng nhật ký phù hợp.</p>`;
    return;
  }

  if (tbody) {
    tbody.innerHTML = audits
      .map(
        (a) => `<tr class="hover:bg-slate-50">
          <td class="py-2 px-3 whitespace-nowrap text-slate-500">${formatDateTime(a.created_at)}</td>
          <td class="py-2 px-3 font-medium text-slate-800">${escapeHtml(a.actor_label)}</td>
          <td class="py-2 px-3 font-mono font-semibold ${
            a.action.includes("CLOCK_SKEW") || a.action.includes("NT1") ? "text-rose-600" : "text-indigo-700"
          }">${escapeHtml(a.action)}</td>
          <td class="py-2 px-3 font-mono text-slate-500">${escapeHtml(a.ip_address)}</td>
          <td class="py-2 px-3 font-mono text-[11px] text-slate-600 max-w-sm truncate" title="${escapeHtml(JSON.stringify(a.new_value || {}))}">${escapeHtml(JSON.stringify(a.new_value || {}))}</td>
        </tr>`
      )
      .join("");
  }

  if (mobileEl) {
    mobileEl.innerHTML = audits
      .map(
        (a) => `<div class="border border-slate-200 rounded-xl p-3 bg-slate-50/70 space-y-1 text-xs">
          <div class="flex flex-wrap items-center justify-between gap-1">
            <span class="font-mono font-semibold text-indigo-700">${escapeHtml(a.action)}</span>
            <span class="text-[11px] text-slate-400">${formatDateTime(a.created_at)}</span>
          </div>
          <p class="text-slate-700"><strong>${escapeHtml(a.actor_label)}</strong> · IP <code class="text-[11px]">${escapeHtml(a.ip_address)}</code></p>
          <p class="font-mono text-[11px] text-slate-500 break-all">${escapeHtml(JSON.stringify(a.new_value || {}))}</p>
        </div>`
      )
      .join("");
  }
}

// ---------------------------------------------------------------------------
// Panel 6: Network & Security Monitor
// ---------------------------------------------------------------------------
function renderNetworkSecurity(ns, policyEnv) {
  if (!ns) return;
  const tlsEl = document.getElementById("net-tls-badge");
  tlsEl.textContent = ns.tls_enabled ? "HTTPS (TLS 1.2+)" : "HTTP (Local Dev)";
  tlsEl.className = `text-lg font-bold mt-1.5 ${ns.tls_enabled ? "text-emerald-700" : "text-amber-600"}`;

  document.getElementById("net-ws-count").textContent = `${ns.ws_online_devices} / ${ns.active_devices}`;
  const skewEl = document.getElementById("net-clock-skew");
  skewEl.textContent = String(ns.clock_skew_alerts_7d);
  skewEl.className = `text-lg font-bold mt-1.5 ${ns.clock_skew_alerts_7d > 0 ? "text-rose-600" : "text-emerald-700"}`;

  const nt1El = document.getElementById("net-nt1-alerts");
  nt1El.textContent = String(ns.nt1_tray_alerts_7d);
  nt1El.className = `text-lg font-bold mt-1.5 ${ns.nt1_tray_alerts_7d > 0 ? "text-rose-600" : "text-emerald-700"}`;

  document.getElementById("net-pol-ver").textContent = `v${ns.policy_version}`;
  document.getElementById("net-hmac-sig").textContent = ns.policy_signature || policyEnv?.signature || "—";
  document.getElementById("net-cert-pin").textContent = ns.cert_pin_sha256 || "Chưa tạo chứng chỉ TLS (chạy server/run_tls_server.py)";
  document.getElementById("net-offline-policy").textContent = `${ns.offline_expiry_days} ngày · ${ns.offline_expiry_mode}`;
  document.getElementById("net-retention").textContent = `Tự động xóa sau ${ns.retention_days} ngày`;

  const jsonBox = document.getElementById("canonical-json-box");
  if (jsonBox && policyEnv?.policy) {
    jsonBox.textContent = JSON.stringify(policyEnv, null, 2);
  }
}

function toggleCanonicalJson() {
  document.getElementById("canonical-json-box")?.classList.toggle("hidden");
}

window.addEventListener("DOMContentLoaded", initApp);
