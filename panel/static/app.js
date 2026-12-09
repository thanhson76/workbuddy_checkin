/* WorkBuddy Auto Check-in Panel · 精密交互与视觉增强脚本（零外部依赖） */
(function () {
  "use strict";

  const PAGE_META = {
    overview: ["Overview", "Account overview, Ho Chi Minh-time schedule and latest runs"],
    accounts: ["Accounts & credentials", "Global Google login, renewal, enable/pause and import"],
    schedule: ["Schedule & policy", "Visual 24-hour Ho Chi Minh-time schedule and policy tuning"],
    logs: ["Run logs", "Highlighted masked log terminal with keyword filter and live tracking"],
    system: ["Notifications & system", "Notifications, engine updates and access security"],
  };

  const TAB_ORDER = ["overview", "accounts", "schedule", "logs", "system"];
  const MAX_SCHEDULES = 24;

  const MODE_LABEL = {
    full: "Full check-in",
    query: "Query assets only",
    refresh: "Refresh token",
    sign_retry: "Check-in retry",
  };

  const TRIGGER_LABEL = {
    manual: "Manual",
    schedule: "Scheduled",
  };

  const STATUS_META = {
    success: ["All succeeded", "badge-ok"],
    partial: ["Partially failed", "badge-warn"],
    failed: ["Failed", "badge-danger"],
    running: ["Running", "badge-info"],
    cancelled: ["Stopped", "badge-muted"],
  };

  const HEALTH_BADGE = {
    healthy: "badge-ok",
    expiring: "badge-warn",
    expired: "badge-danger",
    paused: "badge-muted",
  };

  const NOTIFY_FIELD_DEFS = [
    ["pushplus_token", "WeChat push token (PushPlus)", "Paste WeChat push token"],
    ["bark_url", "Apple push URL (Bark)", "e.g. https://api.day.app/your-key"],
    ["wxpusher_app_token", "WxPusher app token", "Enter app token"],
    ["wxpusher_uid", "WxPusher recipient IDs", "Comma-separated IDs"],
    ["serverchan_sendkey", "ServerChan send key", "Enter send key"],
    ["wecom_webhook", "WeCom bot webhook URL", "Enter full group bot webhook URL"],
    ["dingtalk_webhook", "DingTalk bot webhook URL", "Enter DingTalk bot webhook URL"],
    ["dingtalk_secret", "DingTalk signing secret (optional)", "Enter when signing is enabled"],
  ];

  // 与后端默认三档对齐的推荐调度方案（Ho Chi Minh time）
  const RECOMMENDED_SCHEDULES = [
    { id: "sch-morning", name: "Morning check-in", time: "07:00", mode: "full", enabled: true },
    { id: "sch-noon", name: "Midday catch-up", time: "12:00", mode: "full", enabled: true },
    { id: "sch-night", name: "Night window", time: "23:30", mode: "full", enabled: true },
  ];

  // 上游国内版引擎真实支持的常用子任务别名速查清单
  const TASK_ALIAS_DEFS = [
    ["checkin", "Daily check-in & streak rewards"],
    ["travel", "Buddy travel claim & depart"],
    ["chat_5", "AI chat x5 activity task"],
    ["lottery", "Growth center lucky draw"],
    ["redeem", "Streak credit redemption"],
    ["gift", "Event gift compensation"],
    ["makeup", "Missed-day make-up"],
    ["badges", "Growth badge check & claim"],
    ["blindbox", "Travel blind box"],
    ["buddy_info", "Buddy info sync check"],
    ["desktop", "Desktop growth fingerprint task"],
  ];

  const HEALTH_PRIORITY = {
    expired: 0,
    expiring: 1,
    healthy: 2,
    paused: 3,
  };

  const state = {
    tab: "overview",
    overview: null,
    config: null,
    runs: [],
    selectedRunId: null,
    selectedRunWasRunning: false,
    liveOffset: 0,
    liveLines: [],
    liveStickBottom: true,
    livePolling: false,
    liveReqSeq: 0,
    overviewReqSeq: 0,
    runsReqSeq: 0,
    startingRun: false,
    logFilter: "all",
    logSearch: "",
    logSearchDebounce: null,
    overviewAccountFilter: "all",
    accountFilter: "all",
    accountSearch: "",
    accountSort: "priority",
    selectedAccountIds: new Set(),
    batchBusy: false,
    trendItems: [],
    liveTimer: null,
    overviewTimer: null,
    clockTimer: null,
    smsCountdown: 0,
    smsTimer: null,
    lastTimelineMinute: -1,
    activeModalId: null,
    modalBusy: false,
    modalTriggerEl: null,
    confirmCallback: null,
    remarkTargetId: null,
  };

  const $ = (id) => document.getElementById(id);


  function displayScheduleName(item) {
    const byId = { "sch-morning": "Morning check-in", "sch-noon": "Midday catch-up", "sch-night": "Night window" };
    const byName = { "早间签到": "Morning check-in", "午间补漏": "Midday catch-up", "夜猫子窗口": "Night window" };
    return byName[item.name] || byId[item.id] || item.name || "Scheduled check-in";
  }

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg, isError) {
    const root = $("toast-root");
    if (!root) return;
    const node = document.createElement("div");
    node.className = "toast " + (isError ? "err" : "ok");
    const dot = document.createElement("span");
    dot.className = "toast-dot";
    const text = document.createElement("span");
    text.textContent = String(msg || "");
    node.appendChild(dot);
    node.appendChild(text);
    root.appendChild(node);
    // 控制同时显示的气泡数量，防止连续操作时遮挡屏幕
    while (root.children.length > 4) {
      root.removeChild(root.firstChild);
    }
    setTimeout(() => {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 3600);
  }

  async function withBusyButton(btn, busyText, fn) {
    if (!btn) return fn();
    if (btn.disabled) return undefined;
    const origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.classList.add("is-loading");
    if (busyText) btn.textContent = busyText;
    try {
      return await fn();
    } finally {
      btn.classList.remove("is-loading");
      btn.innerHTML = origHtml;
      btn.disabled = false;
    }
  }

  async function copyTextSafe(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    // 兼容非加密自部署地址（纯 HTTP 局域网/公网 IP）的降级复制方案
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-9999px";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    let copied = false;
    try {
      copied = document.execCommand("copy");
    } finally {
      document.body.removeChild(area);
    }
    if (!copied) {
      throw new Error("Clipboard access is blocked by the browser");
    }
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.round(Number(sec) || 0));
    if (s < 60) return s + " sec";
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return m + " min " + rem + " sec";
  }

  function formatCountdown(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (h > 0) return h + " h " + m + " min from now";
    if (m > 0) return m + " min from now";
    return "Starting soon";
  }

  function normalizeCnPhone(rawPhone) {
    const raw = String(rawPhone || "").trim().replace(/[\s\-()]+/g, "");
    if (!raw) return "";
    const prefixes = ["+86", "0086", "86"];
    for (let i = 0; i < prefixes.length; i++) {
      const p = prefixes[i];
      if (raw.startsWith(p)) {
        const rest = raw.slice(p.length);
        if (/^1\d{10}$/.test(rest)) return rest;
      }
    }
    return raw;
  }

  function formatNumber(n) {
    const num = Number(n);
    if (!Number.isFinite(num)) return String(n);
    return num.toLocaleString("zh-CN", { maximumFractionDigits: 2 });
  }

  function getBeijingDateParts() {
    const now = new Date();
    const utcMs = now.getTime() + now.getTimezoneOffset() * 60000;
    const bj = new Date(utcMs + 7 * 3600000);
    const hh = bj.getHours();
    const mm = bj.getMinutes();
    const ss = bj.getSeconds();
    const pad = (x) => (x < 10 ? "0" + x : String(x));
    return {
      hh,
      mm,
      ss,
      text: pad(hh) + ":" + pad(mm) + ":" + pad(ss),
      minuteOfDay: hh * 60 + mm,
    };
  }

  // ---------------- 主题切换 ----------------

  function applyTheme(theme) {
    const mode = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", mode);
    try {
      localStorage.setItem("wb_panel_theme", mode);
    } catch (_) {}
    const lbl = $("theme-toggle-text");
    if (lbl) lbl.textContent = mode === "dark" ? "Light" : "Dark";
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem("wb_panel_theme") || "dark";
    } catch (_) {}
    applyTheme(saved);
  }

  // ---------------- 弹窗与键盘焦点管理 ----------------

  function getFocusableIn(container) {
    if (!container) return [];
    const selector = [
      'button:not([disabled]):not(.hidden)',
      'input:not([disabled]):not([type="hidden"]):not(.hidden)',
      'select:not([disabled]):not(.hidden)',
      'textarea:not([disabled]):not(.hidden)',
      'a[href]',
      '[tabindex]:not([tabindex="-1"])',
    ].join(",");
    return Array.from(container.querySelectorAll(selector)).filter((el) => {
      return el.offsetParent !== null && !el.closest(".hidden");
    });
  }

  function setModalBusy(busy) {
    state.modalBusy = Boolean(busy);
    if (!state.activeModalId) return;
    const modal = $(state.activeModalId);
    if (!modal) return;
    modal.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
      btn.disabled = state.modalBusy;
    });
  }

  function openModal(id, focusEl) {
    if (state.modalBusy) return;
    const modal = $(id);
    if (!modal) return;
    if (state.activeModalId && state.activeModalId !== id) {
      const prev = $(state.activeModalId);
      if (prev) prev.classList.add("hidden");
    }
    if (!state.activeModalId) {
      state.modalTriggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    state.activeModalId = id;
    modal.classList.remove("hidden");
    document.body.classList.add("modal-open");
    modal.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
      btn.disabled = false;
    });

    const target =
      focusEl ||
      getFocusableIn(modal).find((el) => !el.classList.contains("btn-close")) ||
      modal.querySelector(".btn-close") ||
      modal.querySelector(".modal-card");
    if (target && typeof target.focus === "function") {
      requestAnimationFrame(() => target.focus());
    }
  }

  function closeModal(id, force) {
    if (state.modalBusy && !force) return;
    const targetId = id || state.activeModalId;
    if (!targetId) return;
    const modal = $(targetId);
    if (modal) {
      modal.classList.add("hidden");
      modal.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
        btn.disabled = false;
      });
    }
    if (targetId === "modal-confirm") {
      state.confirmCallback = null;
    } else if (targetId === "modal-remark") {
      state.remarkTargetId = null;
    }
    if (state.activeModalId === targetId) {
      state.activeModalId = null;
    }
    const anyVisible = document.querySelector(".modal-backdrop:not(.hidden)");
    if (!anyVisible) {
      document.body.classList.remove("modal-open");
      const restore = state.modalTriggerEl;
      state.modalTriggerEl = null;
      if (restore && restore.isConnected && typeof restore.focus === "function") {
        restore.focus();
      }
    }
  }

  function closeAllModals(force) {
    if (state.modalBusy && !force) return;
    document.querySelectorAll(".modal-backdrop").forEach((m) => {
      m.classList.add("hidden");
      m.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
        btn.disabled = false;
      });
    });
    state.activeModalId = null;
    state.confirmCallback = null;
    state.remarkTargetId = null;
    document.body.classList.remove("modal-open");
    const restore = state.modalTriggerEl;
    state.modalTriggerEl = null;
    if (restore && restore.isConnected && typeof restore.focus === "function") {
      restore.focus();
    }
  }

  function trapModalFocus(ev) {
    if (!state.activeModalId) return;
    const modal = $(state.activeModalId);
    if (!modal || modal.classList.contains("hidden")) return;
    const list = getFocusableIn(modal);
    if (!list.length) {
      // 提交中All控件禁用时，将焦点牢牢锁在弹窗卡片容器内防止逃逸到背景页
      ev.preventDefault();
      const card = modal.querySelector(".modal-card");
      if (card && typeof card.focus === "function") card.focus();
      return;
    }
    const first = list[0];
    const last = list[list.length - 1];
    if (ev.shiftKey) {
      if (document.activeElement === first || !modal.contains(document.activeElement)) {
        ev.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !modal.contains(document.activeElement)) {
      ev.preventDefault();
      first.focus();
    }
  }

  function openConfirmModal(opts) {
    if (state.modalBusy) return;
    const cfg = opts || {};
    $("modal-confirm-title").textContent = cfg.title || "Confirm action";
    $("modal-confirm-desc").textContent = cfg.desc || "";
    const extraEl = $("modal-confirm-extra");
    if (cfg.extra) {
      extraEl.textContent = cfg.extra;
      extraEl.classList.remove("hidden");
    } else {
      extraEl.textContent = "";
      extraEl.classList.add("hidden");
    }
    const iconEl = $("modal-confirm-icon");
    const tone = cfg.danger ? "is-danger" : (cfg.tone === "info" ? "is-info" : "is-warn");
    iconEl.className = "confirm-icon " + tone;

    const okBtn = $("btn-confirm-ok");
    okBtn.textContent = cfg.confirmText || "Confirm";
    okBtn.className = "btn " + (cfg.danger ? "btn-danger" : "btn-primary");
    $("btn-confirm-cancel").textContent = cfg.cancelText || "Cancel";

    state.confirmCallback = typeof cfg.onConfirm === "function" ? cfg.onConfirm : null;
    openModal("modal-confirm", okBtn);
  }

  function updateRemarkCounter() {
    const inp = $("remark-input");
    const cnt = $("remark-char-count");
    if (inp && cnt) {
      cnt.textContent = inp.value.length + " / 40";
    }
  }

  function openRemarkModal(accountId, maskedPhone, currentRemark) {
    if (state.modalBusy) return;
    state.remarkTargetId = accountId;
    $("remark-account-label").textContent = "Account: " + (maskedPhone || "Unknown account") + " (blank clears the note)";
    const inp = $("remark-input");
    inp.value = currentRemark || "";
    updateRemarkCounter();
    $("remark-feedback").classList.add("hidden");
    openModal("modal-remark", inp);
    requestAnimationFrame(() => inp.select());
  }

  // ---------------- 接口请求封装 ----------------

  async function api(url, opts) {
    const options = Object.assign({ method: "GET", credentials: "same-origin" }, opts || {});
    const headers = Object.assign({ "X-Requested-With": "fetch" }, options.headers || {});
    if (options.body && typeof options.body === "object") {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    options.headers = headers;

    let resp;
    try {
      resp = await fetch(url, options);
    } catch (_) {
      throw new Error("Cannot reach the panel service; check the network or whether the service is restarting");
    }

    let data = {};
    try {
      data = await resp.json();
    } catch (_) {
      data = { ok: false, message: "The server returned an unreadable response" };
    }
    if (resp.status === 401 && url !== "/api/auth/login") {
      enterLoginView("Session expired; enter the admin password again");
      const err = new Error(data.message || "Not signed in");
      err.status = 401;
      err.data = data;
      throw err;
    }
    if (!resp.ok || data.ok === false) {
      const err = new Error(data.message || ("Request failed (status " + resp.status + "）"));
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function enterLoginView(errMsg) {
    closeAllModals(true);
    stopTimers();
    state.modalBusy = false;
    state.batchBusy = false;
    state.selectedAccountIds.clear();
    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    const errBox = $("login-error");
    if (errMsg) {
      errBox.textContent = errMsg;
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
    }
    const pwdInput = $("login-password");
    pwdInput.value = "";
    pwdInput.type = "password";
    const eyeBtn = $("btn-toggle-pwd");
    if (eyeBtn) {
      eyeBtn.setAttribute("aria-pressed", "false");
      eyeBtn.setAttribute("aria-label", "Show password");
    }
    pwdInput.focus();
  }

  function enterAppView() {
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    startClock();
    startOverviewPolling();
    switchTab(state.tab);
  }

  function stopLiveTimer() {
    if (state.liveTimer) {
      clearInterval(state.liveTimer);
      state.liveTimer = null;
    }
    state.livePolling = false;
  }

  function resetSmsTimer() {
    if (state.smsTimer) {
      clearInterval(state.smsTimer);
      state.smsTimer = null;
    }
    state.smsCountdown = 0;
    const btn = $("btn-send-sms");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Send code";
    }
  }

  function stopTimers() {
    stopLiveTimer();
    if (state.overviewTimer) { clearInterval(state.overviewTimer); state.overviewTimer = null; }
    if (state.clockTimer) { clearInterval(state.clockTimer); state.clockTimer = null; }
    if (state.logSearchDebounce) { clearTimeout(state.logSearchDebounce); state.logSearchDebounce = null; }
    resetSmsTimer();
  }

  function startClock() {
    const tick = () => {
      const p = getBeijingDateParts();
      const el = $("live-beijing-clock");
      if (el) el.textContent = p.text;
      // 跨分钟自动Refresh 24 小时时间轴的「Now」指针位置
      if (p.minuteOfDay !== state.lastTimelineMinute) {
        state.lastTimelineMinute = p.minuteOfDay;
        if (state.tab === "overview" && state.overview && state.overview.scheduler) {
          renderDayTimeline("overview-timeline", state.overview.scheduler.schedules || []);
        } else if (state.tab === "schedule") {
          refreshSchedulePreview();
        }
      }
    };
    tick();
    if (state.clockTimer) clearInterval(state.clockTimer);
    state.clockTimer = setInterval(tick, 1000);
  }

  function shouldPauseBackgroundOverviewPoll() {
    if (document.hidden) return true;
    if ($("app-view").classList.contains("hidden")) return true;
    // 打开任意弹窗时Pause后台Refresh，防止干扰操作
    if (state.activeModalId) return true;
    // 在账号页勾选批量操作、执行批量请求或搜索输入时skipped静默Refresh，避免重建列表打断交互
    if (state.tab === "accounts") {
      if (state.selectedAccountIds.size > 0 || state.batchBusy) return true;
      const activeEl = document.activeElement;
      if (activeEl === $("account-search-input") || activeEl === $("account-sort-select")) return true;
    }
    return false;
  }

  function startOverviewPolling() {
    if (state.overviewTimer) clearInterval(state.overviewTimer);
    state.overviewTimer = setInterval(() => {
      if (shouldPauseBackgroundOverviewPoll()) return;
      if (state.tab === "overview" || state.tab === "accounts") {
        loadOverview(true).catch(() => {});
      }
    }, 8000);
  }

  function switchTab(tabName, options) {
    const opts = options || {};
    const prevTab = state.tab;
    state.tab = tabName;
    if (prevTab === "logs" && tabName !== "logs") {
      // 离开Log页立即PauseLive log轮询，避免无谓后台拉取
      stopLiveTimer();
    }

    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      if (active) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== "tab-" + tabName);
    });
    const meta = PAGE_META[tabName] || ["Auto check-in panel", ""];
    $("page-title").textContent = meta[0];
    $("page-subtitle").textContent = meta[1];

    if (opts.skipFetch) return;

    if (tabName === "overview" || tabName === "accounts") {
      loadOverview(false).catch((e) => showToast(e.message, true));
    } else if (tabName === "schedule" || tabName === "system") {
      Promise.all([loadConfig(), loadOverview(true)]).catch((e) => showToast(e.message, true));
    } else if (tabName === "logs") {
      loadRunsList(false).catch((e) => showToast(e.message, true));
    }
  }

  // ---------------- 24 小时调度轨道渲染（防边缘裁切 + 邻近防重叠） ----------------

  function renderDayTimeline(containerId, schedules) {
    const el = $(containerId);
    if (!el) return;
    const nowPct = (getBeijingDateParts().minuteOfDay / 1440) * 100;
    const nowAlignCls = nowPct <= 7 ? " align-left" : (nowPct >= 93 ? " align-right" : "");
    const rawItems = Array.isArray(schedules) ? schedules : [];

    // 过滤有效节点并按时间排序，采用三轨道贪心避让算法防密集叠压与边缘裁切
    const parsed = [];
    rawItems.forEach((s) => {
      const parts = String(s.time || "").split(":");
      if (parts.length !== 2) return;
      const hh = Number(parts[0]);
      const mm = Number(parts[1]);
      if (!Number.isInteger(hh) || !Number.isInteger(mm) || hh < 0 || hh > 23 || mm < 0 || mm > 59) return;
      const mins = hh * 60 + mm;
      const pct = Math.max(1.2, Math.min(98.8, (mins / 1440) * 100));
      parsed.push({ item: s, mins: mins, pct: pct });
    });
    parsed.sort((a, b) => a.mins - b.mins);

    const laneRight = [-999, -999, -999];
    let maxLaneUsed = 0;
    const tagHalfWidth = 6.2;
    const minGap = 1.4;

    const pinsHtml = parsed
      .map((entry) => {
        const s = entry.item;
        const pct = entry.pct;
        const alignCls = pct <= 9 ? " align-left" : (pct >= 91 ? " align-right" : "");
        const leftEdge = alignCls === " align-left" ? pct : (alignCls === " align-right" ? pct - tagHalfWidth * 2 : pct - tagHalfWidth);
        const rightEdge = alignCls === " align-left" ? pct + tagHalfWidth * 2 : (alignCls === " align-right" ? pct : pct + tagHalfWidth);

        let chosenLane = -1;
        for (let lane = 0; lane < laneRight.length; lane++) {
          if (leftEdge >= laneRight[lane] + minGap) {
            chosenLane = lane;
            break;
          }
        }
        if (chosenLane === -1) {
          // 极端密集时挑选最远（冲突最小）的轨道
          chosenLane = 0;
          for (let lane = 1; lane < laneRight.length; lane++) {
            if (laneRight[lane] < laneRight[chosenLane]) chosenLane = lane;
          }
        }
        laneRight[chosenLane] = Math.max(laneRight[chosenLane], rightEdge);
        if (chosenLane > maxLaneUsed) maxLaneUsed = chosenLane;

        const disCls = s.enabled === false ? " disabled" : "";
        const lanePinCls = chosenLane === 1 ? " lane-1 is-staggered" : (chosenLane >= 2 ? " lane-2" : "");
        const laneTagCls = chosenLane === 1 ? " lane-1 is-staggered" : (chosenLane >= 2 ? " lane-2" : "");
        const title = escapeHtml(displayScheduleName(s) + " " + s.time + "（" + (MODE_LABEL[s.mode] || s.mode) + "）");
        return (
          '<div class="tl-pin' + disCls + lanePinCls + '" style="left:' + pct.toFixed(2) + '%" title="' + title + '">' +
          '  <span class="tl-pin-tag' + alignCls + laneTagCls + '">' + escapeHtml(s.time) + "</span>" +
          "</div>"
        );
      })
      .join("");

    el.classList.remove("tl-lanes-1", "tl-lanes-2", "tl-lanes-3");
    el.classList.add("tl-lanes-" + (maxLaneUsed + 1));

    // Night window：00:00–08:00（0%..33.33%）与 23:00–24:00（95.83%..100%）
    el.innerHTML =
      '<div class="tl-rail">' +
      '  <div class="tl-night-band" style="left:0;width:33.33%" title="Night window 00:00–08:00"></div>' +
      '  <div class="tl-night-band" style="left:95.83%;width:4.17%" title="Night window 23:00–24:00"></div>' +
      '  <div class="tl-now-needle" style="left:' + nowPct.toFixed(2) + '%">' +
      '    <span class="tl-now-label' + nowAlignCls + '">Now</span>' +
      "  </div>" +
      pinsHtml +
      "</div>" +
      '<div class="tl-ticks"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>24:00</span></div>';
  }

  // ---------------- Last 7 days trend微柱图 ----------------

  function getBeijingDateKey(offsetDays) {
    const now = new Date();
    const utcMs = now.getTime() + now.getTimezoneOffset() * 60000;
    const bj = new Date(utcMs + 7 * 3600000 + (offsetDays || 0) * 86400000);
    const pad = (x) => (x < 10 ? "0" + x : String(x));
    const y = bj.getFullYear();
    const m = pad(bj.getMonth() + 1);
    const d = pad(bj.getDate());
    return { date: y + "-" + m + "-" + d, label: m + "-" + d };
  }

  function normalizeDailyTrend(rawTrend, recentRuns) {
    if (Array.isArray(rawTrend) && rawTrend.length > 0) {
      return rawTrend.slice(-7).map((item) => {
        const dStr = String(item.date || item.day || "");
        const success = Math.max(0, Number(item.success != null ? item.success : item.ok) || 0);
        const partial = Math.max(0, Number(item.partial) || 0);
        const failed = Math.max(0, Number(item.failed != null ? item.failed : item.fail) || 0);
        const cancelled = Math.max(0, Number(item.cancelled) || 0);
        const total = Math.max(success + partial + failed + cancelled, Number(item.total) || 0);
        return {
          date: dStr,
          label: String(item.label || (dStr.length >= 10 ? dStr.slice(5, 10) : dStr)),
          success,
          partial,
          failed,
          cancelled,
          total,
        };
      });
    }
    // 兼容未提供 daily_trend 的后端版本：按近 7 days leftHo Chi Minh time日期从 recent_runs 兜底聚合
    const buckets = [];
    const byDate = {};
    for (let offset = -6; offset <= 0; offset++) {
      const info = getBeijingDateKey(offset);
      const row = { date: info.date, label: info.label, success: 0, partial: 0, failed: 0, cancelled: 0, total: 0 };
      buckets.push(row);
      byDate[info.date] = row;
    }
    (Array.isArray(recentRuns) ? recentRuns : []).forEach((r) => {
      const dayKey = String(r.started_at || "").slice(0, 10);
      const b = byDate[dayKey];
      if (!b) return;
      if (r.status === "success") b.success += 1;
      else if (r.status === "partial") b.partial += 1;
      else if (r.status === "failed") b.failed += 1;
      else if (r.status === "cancelled") b.cancelled += 1;
      else return;
      b.total += 1;
    });
    return buckets;
  }

  function formatTrendDayDetail(item) {
    if (!item) return "Daily results in Ho Chi Minh time; hover or tap a bar for details";
    if (!item.total) return item.date + ": no completed runs that day";
    const parts = ["Success " + item.success];
    if (item.partial > 0) parts.push("Partial " + item.partial);
    if (item.failed > 0) parts.push("Failed " + item.failed);
    if (item.cancelled > 0) parts.push("Stop " + item.cancelled);
    return item.date + " (" + item.total + " runs): " + parts.join(" · ");
  }

  function renderOverviewTrend(data) {
    const chart = $("overview-trend-chart");
    const chip = $("trend-summary-chip");
    const detailEl = $("trend-hover-detail");
    if (!chart) return;

    const items = normalizeDailyTrend(data && data.daily_trend, data && data.recent_runs);
    state.trendItems = items;
    const todayKey = getBeijingDateKey(0).date;
    const maxTotal = items.reduce((m, x) => Math.max(m, x.total), 0);
    const sumTotal = items.reduce((s, x) => s + x.total, 0);
    const sumOk = items.reduce((s, x) => s + x.success, 0);
    const okRate = sumTotal > 0 ? Math.round((sumOk / sumTotal) * 100) : 0;

    if (chip) {
      chip.textContent = sumTotal > 0 ? ("7 days: " + sumTotal + " runs · success rate " + okRate + "%") : "No records in 7 days";
    }
    if (detailEl) {
      detailEl.textContent = sumTotal > 0
        ? "Daily results in Ho Chi Minh time; hover or tap a bar for details"
        : "No completed check-ins in the last 7 days; the daily trend will appear after a run";
    }

    chart.innerHTML = items
      .map((item, idx) => {
        const isToday = item.date === todayKey;
        const barH = maxTotal > 0 && item.total > 0 ? Math.max(18, Math.round((item.total / maxTotal) * 100)) : 0;
        let segsHtml = '<div class="trend-empty-bar"></div>';
        if (item.total > 0) {
          const makeSeg = (cnt, cls) => {
            if (!cnt) return "";
            const h = Math.max(6, Math.round((cnt / item.total) * barH));
            return '<span class="trend-seg ' + cls + '" style="height:' + h + '%"></span>';
          };
          segsHtml =
            makeSeg(item.success, "trend-seg-ok") +
            makeSeg(item.partial, "trend-seg-warn") +
            makeSeg(item.failed, "trend-seg-danger") +
            makeSeg(item.cancelled, "trend-seg-muted");
        }
        const tip = escapeHtml(formatTrendDayDetail(item));
        return (
          '<button type="button" class="trend-col' +
          (item.total > 0 ? " has-data" : "") +
          (isToday ? " is-today" : "") +
          '" data-trend-idx="' + idx + '" title="' + tip + '" aria-label="' + tip + '">' +
          '  <span class="trend-count">' + (item.total > 0 ? escapeHtml(item.total) : "·") + "</span>" +
          '  <div class="trend-bar-track">' + segsHtml + "</div>" +
          '  <span class="trend-date">' + escapeHtml(isToday ? "Today" : item.label) + "</span>" +
          "</button>"
        );
      })
      .join("");
  }

  // ---------------- 总览与账号渲染 ----------------

  function formatDiskUsage(kb) {
    const n = Number(kb);
    if (!Number.isFinite(n) || n <= 0) return "";
    if (n >= 1024) return "Storage " + (n / 1024).toFixed(1) + " MB";
    return "Storage " + Math.round(n) + " KB";
  }

  async function loadOverview(silent) {
    const seq = ++state.overviewReqSeq;
    const data = await api("/api/overview");
    if (seq !== state.overviewReqSeq) return;
    state.overview = data;
    // 清理批量勾选中已不存在的账号标识
    const validIds = new Set((data.accounts || []).map((a) => String(a.id)));
    state.selectedAccountIds.forEach((id) => {
      if (!validIds.has(id)) state.selectedAccountIds.delete(id);
    });
    renderTopActiveBanner(data.active_run);
    renderSidebarInfo(data);
    renderExpiryAlertBanner(data.accounts || []);
    renderOverviewStats(data);
    renderDayTimeline("overview-timeline", (data.scheduler && data.scheduler.schedules) || []);
    renderOverviewTrend(data);
    renderOverviewAccounts(data.accounts || []);
    renderOverviewRuns(data.recent_runs || []);
    renderAccountsManage(data.accounts || []);
    renderEngineInfo(data.engine || {});
    updateAccountFilterPills(data.accounts || []);
  }

  function renderTopActiveBanner(active) {
    const banner = $("active-run-banner");
    if (active && active.running) {
      banner.classList.remove("hidden");
      $("active-run-text").textContent =
        "Run #" + active.run_id + "（" + (MODE_LABEL[active.mode] || active.mode) + "）Running";
      $("btn-banner-log").onclick = () => openRunLog(active.run_id, false);
    } else {
      banner.classList.add("hidden");
      $("btn-banner-log").onclick = null;
    }
  }

  function renderSidebarInfo(data) {
    const engVer = (data.engine && data.engine.script_version) || "Unknown";
    $("sidebar-version").textContent = "Panel v" + data.version + " · Engine " + engVer;
    const navCnt = $("nav-badge-accounts");
    if (navCnt) navCnt.textContent = String((data.stats && data.stats.total_accounts) || 0);

    const sch = data.scheduler || {};
    const dot = $("sidebar-next-badge");
    if (!sch.enabled) {
      $("sidebar-next-run").textContent = "Scheduler paused";
      if (dot) dot.className = "dot-status dot-muted";
    } else if (sch.next_run) {
      $("sidebar-next-run").textContent = sch.next_run.time + " · " + formatCountdown(sch.next_run.in_seconds);
      if (dot) dot.className = "dot-status dot-ok";
    } else {
      $("sidebar-next-run").textContent = "No slots enabled";
      if (dot) dot.className = "dot-status dot-muted";
    }
  }

  function renderExpiryAlertBanner(accounts) {
    const banner = $("expiry-alert-banner");
    if (!banner) return;
    const expiredList = accounts.filter((a) => a.health === "expired");
    const expiringList = accounts.filter((a) => a.health === "expiring");
    if (!expiredList.length && !expiringList.length) {
      banner.classList.add("hidden");
      return;
    }

    const isDanger = expiredList.length > 0;
    banner.className = "expiry-banner" + (isDanger ? " is-danger" : "");
    const titleParts = [];
    if (expiredList.length) titleParts.push(expiredList.length + " account credentials expired");
    if (expiringList.length) titleParts.push(expiringList.length + " account tokens expiring soon");
    $("expiry-banner-title").textContent = "Credential health alerts：" + titleParts.join("，");

    const sampleNames = expiredList.concat(expiringList).slice(0, 4).map((a) => {
      const label = a.remark ? (a.masked_phone + "（" + a.remark + "）") : a.masked_phone;
      if (a.health === "expired") return label + " expired";
      const rtDays = a.rt_meta && a.rt_meta.days_left != null ? Number(a.rt_meta.days_left) : null;
      const atDays = a.at_meta && a.at_meta.days_left != null ? Number(a.at_meta.days_left) : null;
      if (rtDays != null && rtDays <= 7) return label + "refresh token: " + Math.max(0, rtDays) + " days left";
      if (atDays != null && atDays <= 5) return label + "access token: " + Math.max(0, atDays) + " days left";
      return label + "renewal due";
    });
    const more = expiredList.length + expiringList.length > 4 ? " etc." : "";
    const tip = isDanger
      ? "Expired accounts need global Google login again; expiring accounts can be renewed in one tap."
      : "Use Refresh all tokens on the right to rotate refresh tokens early and avoid interruptions.";
    $("expiry-banner-desc").textContent = "Accounts: " + sampleNames.join("、") + more + "。" + tip;

    const inspectBtn = $("btn-expiry-inspect");
    if (inspectBtn) {
      inspectBtn.dataset.targetFilter = isDanger ? "expired" : "expiring";
    }
  }

  function renderOverviewStats(data) {
    const accounts = Array.isArray(data.accounts) ? data.accounts : [];
    const st = data.stats || {};
    const total = st.total_accounts != null ? st.total_accounts : accounts.length;
    const enabled = st.enabled_accounts != null ? st.enabled_accounts : accounts.filter((a) => a.enabled).length;
    const healthy = st.healthy_accounts != null ? st.healthy_accounts : accounts.filter((a) => a.health === "healthy").length;
    const expired = st.expired_accounts != null ? st.expired_accounts : accounts.filter((a) => a.health === "expired").length;
    const expiring = st.expiring_accounts != null ? st.expiring_accounts : accounts.filter((a) => a.health === "expiring").length;
    const paused = st.paused_accounts != null ? st.paused_accounts : accounts.filter((a) => a.health === "paused").length;

    $("stat-accounts").textContent = total + " / " + enabled;
    $("stat-accounts-sub").textContent = total
      ? "Enable " + enabled + " accounts" + (paused > 0 ? " · Paused " + paused + " accounts" : " auto-run accounts")
      : "Add an account with global Google login first";

    $("stat-health").textContent = healthy + " / " + total;
    const ratio = total > 0 ? Math.round((healthy / total) * 100) : 0;
    const bar = $("stat-health-bar");
    const iconBox = $("stat-health-icon");
    bar.style.width = ratio + "%";
    const barTone = expired > 0 ? " danger" : (expiring > 0 || (ratio < 100 && total > 0) ? " warn" : "");
    bar.className = "mini-progress-fill" + barTone;
    iconBox.className =
      "stat-icon " + (expired > 0 ? "stat-icon-danger" : (expiring > 0 ? "stat-icon-amber" : "stat-icon-emerald"));

    if (expired > 0) {
      $("stat-health-sub").textContent =
        "Alerts: " + expired + " expired" + (expiring > 0 ? "、" + expiring + " expiring soon" : "") + ", please handle soon";
    } else if (expiring > 0) {
      $("stat-health-sub").textContent = "Reminder: " + expiring + " account tokens expiring soon; renew now";
    } else if (total > 0) {
      $("stat-health-sub").textContent = "Credential health " + ratio + "%, all good";
    } else {
      $("stat-health-sub").textContent = "Waiting for accounts";
    }

    const sch = data.scheduler || {};
    if (!sch.enabled) {
      $("stat-next-time").textContent = "Paused";
      $("stat-next-sub").textContent = "Enable it in Schedule & policy";
    } else if (sch.next_run) {
      $("stat-next-time").textContent = sch.next_run.time;
      $("stat-next-sub").textContent = displayScheduleName(sch.next_run) + " · " + formatCountdown(sch.next_run.in_seconds);
    } else {
      $("stat-next-time").textContent = "Not set";
      $("stat-next-sub").textContent = "No enabled schedule";
    }

    const eng = data.engine || {};
    $("stat-engine").textContent = eng.script_version || "Not ready";
    const subParts = [];
    if (data.rss_mb > 0) subParts.push("Memory " + data.rss_mb + " MB");
    const diskText = formatDiskUsage(data.disk_usage_kb);
    if (diskText) subParts.push(diskText);
    const chCount = (data.notify_configured || []).length;
    subParts.push(chCount > 0 ? "Connected " + chCount + " notification channels" : "No notifications configured");
    $("stat-engine-sub").textContent = subParts.join(" · ");
  }

  function renderLifespanRow(label, meta, maxDays, warnThreshold) {
    const days = meta && meta.days_left != null ? Number(meta.days_left) : null;
    const expired = Boolean(meta && meta.expired);
    const threshold = warnThreshold || 5;
    let pct = 0;
    let cls = "";
    let text = "Unknown";
    if (days != null && Number.isFinite(days)) {
      if (expired || days <= 0) {
        pct = 4;
        cls = "danger";
        text = "Expired";
      } else {
        pct = Math.max(6, Math.min(100, Math.round((days / maxDays) * 100)));
        text = "" + days + " days left";
        if (days <= threshold) cls = "warn";
      }
    }
    return (
      '<div class="lifespan-row">' +
      '  <span class="lifespan-k">' + escapeHtml(label) + "</span>" +
      '  <div class="mini-progress-track"><div class="mini-progress-fill ' + cls + '" style="width:' + pct + '%"></div></div>' +
      '  <span class="lifespan-v ' + cls + '">' + escapeHtml(text) + "</span>" +
      "</div>"
    );
  }

  function renderOverviewAccounts(accounts) {
    const grid = $("overview-accounts-grid");
    const sumChip = $("overview-total-credits");
    const totalCredits = accounts.reduce((acc, item) => {
      const n = item.last_summary && item.last_summary.credits_num;
      return Number.isFinite(Number(n)) ? acc + Number(n) : acc;
    }, 0);
    if (totalCredits > 0) {
      sumChip.textContent = "Total remaining credits " + formatNumber(totalCredits);
      sumChip.classList.remove("hidden");
    } else {
      sumChip.classList.add("hidden");
    }

    if (!accounts.length) {
      grid.innerHTML =
        '<div class="empty-box"><div>No global accounts yet. Use Global login / Add account at the top right to connect with Google.</div></div>';
      return;
    }

    const filter = state.overviewAccountFilter || "all";
    const filtered = accounts.filter((acc) => {
      if (filter === "all") return true;
      if (filter === "attention") return acc.health === "expired" || acc.health === "expiring";
      return acc.health === filter;
    });

    if (!filtered.length) {
      grid.innerHTML =
        '<div class="empty-box">' +
        "  <div>No account cards match the current filter.</div>" +
        '  <button type="button" class="btn btn-xs btn-secondary" data-reset-ov-filter="1">Show all accounts</button>' +
        "</div>";
      return;
    }

    grid.innerHTML = filtered
      .map((acc) => {
        const sm = acc.last_summary || {};
        const badgeCls = HEALTH_BADGE[acc.health] || "badge-muted";
        const avatarTxt = (acc.masked_phone || "??").slice(-2);
        const hasNum = sm.credits_num != null && Number.isFinite(Number(sm.credits_num));
        const creditsHtml = hasNum
          ? '<span class="credit-val">' + escapeHtml(formatNumber(sm.credits_num)) + '</span><span class="credit-unit">credits</span>'
          : '<span class="credit-val muted" style="font-size:16px">' + escapeHtml(sm.credits_text || "Waiting for first sync") + "</span>";
        const levelVal = sm.level && sm.level !== "?" ? "Lv." + sm.level : "Level unknown";
        const cStreak = sm.checkin_streak != null && sm.checkin_streak !== "?" ? "Streak " + sm.checkin_streak + " days left" : "Streak --";
        const aStreak = sm.active_streak != null && sm.active_streak !== "?" ? "Active " + sm.active_streak + " days left" : "Active --";
        const energy = sm.energy != null && sm.energy !== "?" ? "Energy " + sm.energy : "Energy --";
        const cardStateCls = acc.health === "expired" ? " is-expired" : (acc.health === "expiring" ? " is-expiring" : "");

        return (
          '<article class="account-card' + cardStateCls + '">' +
          '  <div class="account-card-head">' +
          '    <div class="account-identity">' +
          '      <div class="account-avatar ' + escapeHtml(acc.health) + '">' + escapeHtml(avatarTxt) + "</div>" +
          '      <div class="account-identity-body">' +
          '        <div class="account-phone">' + escapeHtml(acc.masked_phone) + "</div>" +
          '        <div class="account-remark" title="' + escapeHtml(acc.remark || "No note") + '">' + escapeHtml(acc.remark || "No note") + "</div>" +
          "      </div>" +
          "    </div>" +
          '    <span class="badge ' + badgeCls + '">' + escapeHtml(acc.health_label) + "</span>" +
          "  </div>" +
          '  <div class="account-hero-credit">' +
          "    <div>" + creditsHtml + "</div>" +
          '    <span class="g-chip">' + escapeHtml(levelVal) + "</span>" +
          "  </div>" +
          '  <div class="growth-chips">' +
          '    <span class="g-chip">' + escapeHtml(cStreak) + "</span>" +
          '    <span class="g-chip">' + escapeHtml(aStreak) + "</span>" +
          '    <span class="g-chip">' + escapeHtml(energy) + "</span>" +
          "  </div>" +
          '  <div class="lifespan-block">' +
          renderLifespanRow("Access token", acc.at_meta, 28, 5) +
          renderLifespanRow("Refresh token", acc.rt_meta, 30, 7) +
          "  </div>" +
          '  <div class="account-card-foot">' +
          '    <span class="account-meta-line">' + escapeHtml(acc.last_message || "Not run yet") + "</span>" +
          '    <div class="btn-group">' +
          '      <button type="button" class="btn btn-xs btn-primary" data-acc-run="full" data-acc-id="' + escapeHtml(acc.id) + '">Check in</button>' +
          '      <button type="button" class="btn btn-xs btn-secondary" data-acc-run="query" data-acc-id="' + escapeHtml(acc.id) + '">Assets</button>' +
          '      <button type="button" class="btn btn-xs btn-ghost" data-acc-refresh="' + escapeHtml(acc.id) + '">Renew</button>' +
          "    </div>" +
          "  </div>" +
          "</article>"
        );
      })
      .join("");
  }

  function renderOverviewRuns(runs) {
    const tbody = $("overview-runs-body");
    if (!runs.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">No runs yet. Use the buttons above to trigger the first check-in.</td></tr>';
      return;
    }
    tbody.innerHTML = runs
      .slice(0, 8)
      .map((r) => {
        const sm = STATUS_META[r.status] || [r.status, "badge-muted"];
        const safeId = escapeHtml(r.id);
        return (
          "<tr>" +
          "<td>#" + safeId + "</td>" +
          "<td>" + escapeHtml(r.started_at) + "</td>" +
          "<td>" + escapeHtml(TRIGGER_LABEL[r.trigger_type] || r.trigger_type) + "</td>" +
          "<td>" + escapeHtml(MODE_LABEL[r.mode] || r.mode) + "</td>" +
          "<td>" + escapeHtml(r.target_masked) + "</td>" +
          '<td><span class="badge ' + sm[1] + '">' + escapeHtml(sm[0]) + "</span> " +
          '<span class="muted">(' + escapeHtml(r.ok_accounts) + "/" + escapeHtml(r.total_accounts) + ")</span></td>" +
          "<td>" + escapeHtml(formatDuration(r.duration_sec)) + "</td>" +
          '<td><button type="button" class="btn btn-xs btn-ghost" data-open-run="' + safeId + '">View</button></td>' +
          "</tr>"
        );
      })
      .join("");
  }

  function updateAccountFilterPills(accounts) {
    const counts = {
      all: accounts.length,
      healthy: 0,
      expiring: 0,
      expired: 0,
      paused: 0,
    };
    accounts.forEach((a) => {
      if (Object.prototype.hasOwnProperty.call(counts, a.health)) {
        counts[a.health] += 1;
      }
    });
    Object.keys(counts).forEach((key) => {
      const el = document.querySelector('[data-cnt-for="' + key + '"]');
      if (el) el.textContent = String(counts[key]);
    });
  }

  function setAccountManageFilter(filterKey) {
    state.accountFilter = filterKey || "all";
    document.querySelectorAll("#account-status-filters .filter-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.accFilter === state.accountFilter);
    });
    renderAccountsManage((state.overview && state.overview.accounts) || []);
  }

  function setOverviewAccountFilter(filterKey) {
    state.overviewAccountFilter = filterKey || "all";
    document.querySelectorAll("#overview-account-filters .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.ovFilter === state.overviewAccountFilter);
    });
    renderOverviewAccounts((state.overview && state.overview.accounts) || []);
  }

  function getAccountMinDaysLeft(acc) {
    const vals = [];
    [acc && acc.at_meta, acc && acc.rt_meta].forEach((m) => {
      if (!m) return;
      if (m.expired) {
        vals.push(-999);
      } else if (m.days_left != null && Number.isFinite(Number(m.days_left))) {
        vals.push(Number(m.days_left));
      }
    });
    return vals.length ? Math.min.apply(null, vals) : 9999;
  }

  function sortAccounts(list, mode) {
    const arr = list.slice();
    if (mode === "credits_desc") {
      arr.sort((a, b) => {
        const ca = a.last_summary && a.last_summary.credits_num != null && Number.isFinite(Number(a.last_summary.credits_num))
          ? Number(a.last_summary.credits_num) : -1;
        const cb = b.last_summary && b.last_summary.credits_num != null && Number.isFinite(Number(b.last_summary.credits_num))
          ? Number(b.last_summary.credits_num) : -1;
        if (cb !== ca) return cb - ca;
        return String(a.masked_phone || "").localeCompare(String(b.masked_phone || ""));
      });
      return arr;
    }
    if (mode === "expiry_asc") {
      arr.sort((a, b) => {
        const da = getAccountMinDaysLeft(a);
        const db = getAccountMinDaysLeft(b);
        if (da !== db) return da - db;
        return String(a.masked_phone || "").localeCompare(String(b.masked_phone || ""));
      });
      return arr;
    }
    // 默认智能排序：Credential expired与Expiring soon置顶，其次按到期升序
    arr.sort((a, b) => {
      const pa = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, a.health) ? HEALTH_PRIORITY[a.health] : 9;
      const pb = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, b.health) ? HEALTH_PRIORITY[b.health] : 9;
      if (pa !== pb) return pa - pb;
      const da = getAccountMinDaysLeft(a);
      const db = getAccountMinDaysLeft(b);
      if (da !== db) return da - db;
      return String(a.masked_phone || "").localeCompare(String(b.masked_phone || ""));
    });
    return arr;
  }

  function buildMaskedAccountSummary(acc) {
    const sm = acc.last_summary || {};
    const credits = sm.credits_num != null && Number.isFinite(Number(sm.credits_num))
      ? formatNumber(sm.credits_num) + " credits"
      : (sm.credits_text || "No data yet");
    const atExp = (acc.at_meta && acc.at_meta.exp_str) || "Unknown";
    const rtExp = (acc.rt_meta && acc.rt_meta.exp_str) || "Unknown";
    const lines = [
      "WorkBuddy account summary (masked)",
      "Account: " + (acc.masked_phone || "Unknown") + (acc.remark ? "（" + acc.remark + "）" : ""),
      "Status: " + (acc.health_label || "Unknown") + "（" + (acc.enabled ? "Enable" : "Paused") + "）",
      "Assets: " + credits +
        " | Level " + (sm.level && sm.level !== "?" ? "Lv." + sm.level : "unknown") +
        " | Streak " + (sm.checkin_streak != null && sm.checkin_streak !== "?" ? sm.checkin_streak + " days left" : "--") +
        " | Active " + (sm.active_streak != null && sm.active_streak !== "?" ? sm.active_streak + " days left" : "--"),
      "Access expires: " + atExp + "｜Refresh expires: " + rtExp,
      "Latest: " + (acc.last_message || "Pending") + (acc.last_run_at ? "（" + acc.last_run_at + "）" : ""),
    ];
    return lines.join("\n");
  }

  function updateBatchBar(visibleIds) {
    const bar = $("accounts-batch-bar");
    const checkAll = $("acc-select-all");
    const cntEl = $("acc-selected-count");
    const enableBtn = $("btn-batch-enable");
    const pauseBtn = $("btn-batch-pause");
    const clearBtn = $("btn-batch-clear");
    if (!bar) return;

    const totalVisible = visibleIds.length;
    if (!totalVisible) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");

    const selectedInVisible = visibleIds.filter((id) => state.selectedAccountIds.has(id)).length;
    const totalSelected = state.selectedAccountIds.size;
    if (checkAll) {
      checkAll.checked = totalVisible > 0 && selectedInVisible === totalVisible;
      checkAll.indeterminate = selectedInVisible > 0 && selectedInVisible < totalVisible;
      checkAll.disabled = state.batchBusy;
    }
    if (cntEl) cntEl.textContent = "Selected " + totalSelected + " accounts";
    if (enableBtn) enableBtn.disabled = totalSelected === 0 || state.batchBusy;
    if (pauseBtn) pauseBtn.disabled = totalSelected === 0 || state.batchBusy;
    if (clearBtn) clearBtn.classList.toggle("hidden", totalSelected === 0);
  }

  function renderAccountsManage(accounts) {
    const wrap = $("accounts-manage-list");
    const summaryEl = $("accounts-filter-summary");
    const clearBtn = $("btn-clear-account-search");
    if (clearBtn) {
      clearBtn.classList.toggle("hidden", !state.accountSearch);
    }

    if (!accounts.length) {
      if (summaryEl) summaryEl.textContent = "";
      updateBatchBar([]);
      wrap.innerHTML = '<div class="empty-box"><div>The vault is empty. Add an account with global Google login.</div></div>';
      return;
    }

    const kw = (state.accountSearch || "").trim().toLowerCase();
    const filter = state.accountFilter || "all";
    const filtered = sortAccounts(
      accounts.filter((acc) => {
        if (filter !== "all" && acc.health !== filter) return false;
        if (!kw) return true;
        const haystack = [
          acc.masked_phone,
          acc.remark,
          acc.health_label,
          acc.last_message,
          acc.at_meta && acc.at_meta.iss,
        ]
          .join(" ")
          .toLowerCase();
        return haystack.indexOf(kw) !== -1;
      }),
      state.accountSort
    );

    if (summaryEl) {
      summaryEl.textContent = (kw || filter !== "all")
        ? "Showing " + filtered.length + " / " + accounts.length + " accounts"
        : "Total " + accounts.length + " accounts";
    }

    if (!filtered.length) {
      updateBatchBar([]);
      wrap.innerHTML =
        '<div class="empty-box">' +
        "  <div>No accounts match the current search or status filter.</div>" +
        '  <button type="button" class="btn btn-xs btn-secondary" data-reset-acc-filter="1">Clear filters</button>' +
        "</div>";
      return;
    }

    updateBatchBar(filtered.map((a) => String(a.id)));

    wrap.innerHTML = filtered
      .map((acc) => {
        const idStr = String(acc.id);
        const checked = state.selectedAccountIds.has(idStr) ? " checked" : "";
        const badgeCls = HEALTH_BADGE[acc.health] || "badge-muted";
        const atExp = (acc.at_meta && acc.at_meta.exp_str) || "Unknown";
        const rtExp = (acc.rt_meta && acc.rt_meta.exp_str) || "Unknown";
        const iss = (acc.at_meta && acc.at_meta.iss) || "Unknown issuer";
        const avatarTxt = (acc.masked_phone || "??").slice(-2);
        const rowStateCls = acc.health === "expired" ? " is-expired" : (acc.health === "expiring" ? " is-expiring" : "");
        return (
          '<div class="account-manage-row' + rowStateCls + '">' +
          '  <div class="account-identity">' +
          '    <input type="checkbox" class="acc-select-check" data-acc-select="' + escapeHtml(idStr) + '" aria-label="Select account ' + escapeHtml(acc.masked_phone) + '"' + checked + ">" +
          '    <div class="account-avatar ' + escapeHtml(acc.health) + '">' + escapeHtml(avatarTxt) + "</div>" +
          '    <div class="stack-sm account-identity-body" style="gap:4px">' +
          '      <div class="btn-group">' +
          '        <span class="account-phone">' + escapeHtml(acc.masked_phone) + "</span>" +
          '        <span class="badge ' + badgeCls + '">' + escapeHtml(acc.health_label) + "</span>" +
          '        <span class="muted account-remark-inline">' + escapeHtml(acc.remark ? "Note: " + acc.remark : "No note") + "</span>" +
          "      </div>" +
          '      <div class="account-meta-line">Access expires: ' + escapeHtml(atExp) + " ｜ Refresh expires: " + escapeHtml(rtExp) + " ｜ Last rotated: " + escapeHtml(acc.updated || "Unknown") + "</div>" +
          '      <div class="account-meta-line">Issuer: ' + escapeHtml(iss) + " ｜ " + escapeHtml(acc.last_message || "Pending") + "</div>" +
          "    </div>" +
          "  </div>" +
          '  <div class="btn-group">' +
          '    <button type="button" class="btn btn-xs btn-primary" data-acc-run="full" data-acc-id="' + escapeHtml(idStr) + '">Check in now</button>' +
          '    <button type="button" class="btn btn-xs btn-secondary" data-acc-refresh="' + escapeHtml(idStr) + '">Renew now</button>' +
          '    <button type="button" class="btn btn-xs btn-ghost" data-acc-copy="' + escapeHtml(idStr) + '">Copy summary</button>' +
          '    <button type="button" class="btn btn-xs btn-ghost" data-acc-remark="' + escapeHtml(idStr) + '" data-cur-remark="' + escapeHtml(acc.remark || "") + '" data-acc-masked="' + escapeHtml(acc.masked_phone) + '">Edit note</button>' +
          '    <button type="button" class="btn btn-xs btn-ghost" data-acc-toggle="' + escapeHtml(idStr) + '" data-cur-enabled="' + (acc.enabled ? "1" : "0") + '">' +
          (acc.enabled ? "Pause" : "Enable") + "</button>" +
          '    <button type="button" class="btn btn-xs btn-danger" data-acc-delete="' + escapeHtml(idStr) + '" data-acc-masked="' + escapeHtml(acc.masked_phone) + '">Delete</button>' +
          "  </div>" +
          "</div>"
        );
      })
      .join("");
  }

  function renderTaskAliasCheatSheet() {
    const grid = $("task-alias-grid");
    if (!grid) return;
    grid.innerHTML = TASK_ALIAS_DEFS.map(([code, desc]) => {
      return (
        '<div class="task-alias-item">' +
        '  <div class="task-alias-info">' +
        '    <span class="task-alias-code">' + escapeHtml(code) + "</span>" +
        '    <span class="task-alias-desc">' + escapeHtml(desc) + "</span>" +
        "  </div>" +
        '  <div class="task-alias-btns">' +
        '    <button type="button" class="alias-mini-btn" data-alias-target="opt-tasks" data-alias-code="' + escapeHtml(code) + '" title="Add to allowlist">+A</button>' +
        '    <button type="button" class="alias-mini-btn" data-alias-target="opt-skip-tasks" data-alias-code="' + escapeHtml(code) + '" title="Add to blocklist">+B</button>' +
        "  </div>" +
        "</div>"
      );
    }).join("");
  }

  function appendTaskAliasToInput(inputId, code) {
    const inp = $(inputId);
    if (!inp) return;
    const parts = inp.value
      .split(/[,\uff0c\u3001\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const exists = parts.some((p) => p.toLowerCase() === code.toLowerCase());
    if (exists) {
      showToast("Already in the list: " + code + "」");
      return;
    }
    parts.push(code);
    inp.value = parts.join(",");
    showToast("Added to " + (inputId === "opt-tasks" ? "allowlist" : "blocklist") + "：" + code);
  }

  // ---------------- 配置页渲染 ----------------

  async function loadConfig() {
    const res = await api("/api/config");
    state.config = res.config;
    renderSchedulerForm(res.config.scheduler || {});
    renderTaskOptionsForm(res.config.task_options || {});
    renderNotifyForm(res.config.notify || {});
  }

  function collectScheduleDraft() {
    const schedules = [];
    document.querySelectorAll("#schedule-rows .schedule-row").forEach((row) => {
      schedules.push({
        id: row.dataset.sid || "",
        name: row.querySelector(".sch-name").value.trim() || "Scheduled task",
        time: row.querySelector(".sch-time").value,
        mode: row.querySelector(".sch-mode").value,
        enabled: row.querySelector(".sch-enabled").checked,
      });
    });
    return schedules;
  }

  function updateScheduleCountChip() {
    const count = document.querySelectorAll("#schedule-rows .schedule-row").length;
    const chip = $("schedule-count-chip");
    if (chip) chip.textContent = count + " / " + MAX_SCHEDULES + " slots";
    const addBtn = $("btn-add-schedule");
    if (addBtn) addBtn.disabled = count >= MAX_SCHEDULES;
  }

  function refreshSchedulePreview() {
    updateScheduleCountChip();
    renderDayTimeline("schedule-timeline-preview", collectScheduleDraft());
  }

  function renderSchedulerForm(sch) {
    $("scheduler-enabled").checked = sch.enabled !== false;
    const container = $("schedule-rows");
    const items = Array.isArray(sch.schedules) ? sch.schedules : [];
    container.innerHTML = "";
    items.forEach((item) => appendScheduleRow(item));
    refreshSchedulePreview();
  }

  function appendScheduleRow(item) {
    const row = document.createElement("div");
    row.className = "schedule-row";
    row.dataset.sid = item.id || "";
    row.innerHTML =
      '<input type="text" class="sch-name" maxlength="32" placeholder="Schedule name" value="' + escapeHtml(displayScheduleName(item)) + '">' +
      '<input type="time" class="sch-time" value="' + escapeHtml(item.time || "07:00") + '">' +
      '<select class="sch-mode">' +
      '  <option value="full"' + (item.mode === "full" ? " selected" : "") + ">Full check-in</option>" +
      '  <option value="query"' + (item.mode === "query" ? " selected" : "") + ">Query assets only</option>" +
      '  <option value="refresh"' + (item.mode === "refresh" ? " selected" : "") + ">Refresh all tokens</option>" +
      '  <option value="sign_retry"' + (item.mode === "sign_retry" ? " selected" : "") + ">Check-in retry only</option>" +
      "</select>" +
      '<label class="toggle-switch"><input type="checkbox" class="sch-enabled"' + (item.enabled !== false ? " checked" : "") + '><span class="toggle-track"></span><span class="toggle-label">Enable</span></label>' +
      '<button type="button" class="btn btn-xs btn-danger sch-del">Delete</button>';
    row.querySelector(".sch-del").onclick = () => {
      row.remove();
      refreshSchedulePreview();
    };
    row.querySelector(".sch-time").addEventListener("change", refreshSchedulePreview);
    row.querySelector(".sch-enabled").addEventListener("change", refreshSchedulePreview);
    $("schedule-rows").appendChild(row);
  }

  function renderTaskOptionsForm(opts) {
    $("opt-tasks").value = opts.tasks || "";
    $("opt-skip-tasks").value = opts.skip_tasks || "";
    $("opt-mp-gap").value = opts.mp_gap != null ? opts.mp_gap : 45;
    $("opt-action-gap").value = opts.action_gap != null ? opts.action_gap : 1.5;
    $("opt-makeup-max").value = opts.makeup_max_per_run != null ? opts.makeup_max_per_run : 0;
    $("opt-timeout").value = opts.run_timeout_minutes != null ? opts.run_timeout_minutes : 45;
    $("opt-keep-runs").value = opts.keep_runs != null ? opts.keep_runs : 120;
    $("opt-activity-fallback").checked = opts.activity_chat_fallback !== false;
    $("opt-activity-force").checked = Boolean(opts.activity_force_chat);
    $("opt-no-desktop").checked = Boolean(opts.no_desktop);
  }

  function setNotifyPolicyUI(policy) {
    $("notify-policy").value = policy || "fail";
    document.querySelectorAll("#notify-policy-segment .policy-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.policy === (policy || "fail"));
    });
  }

  function renderNotifyForm(notify) {
    setNotifyPolicyUI(notify.policy || "fail");
    const grid = $("notify-fields-grid");
    const fields = notify.fields || {};
    grid.innerHTML = NOTIFY_FIELD_DEFS.map(([key, label, placeholder]) => {
      const info = fields[key] || { configured: false, preview: "" };
      const statusHtml = info.configured
        ? '<span class="badge badge-ok">Configured: ' + escapeHtml(info.preview) + "</span>"
        : '<span class="badge badge-muted">Not configured</span>';
      return (
        '<div class="notify-field-box">' +
        '  <div class="notify-field-head"><span>' + escapeHtml(label) + "</span>" + statusHtml + "</div>" +
        '  <input type="password" autocomplete="off" data-notify-input="' + escapeHtml(key) + '" placeholder="' +
        escapeHtml(info.configured ? "Leave blank to keep; enter a new value to replace" : placeholder) + '">' +
        (info.configured
          ? '<label class="toggle-switch"><input type="checkbox" data-notify-clear="' + escapeHtml(key) + '"><span class="toggle-track"></span><span class="toggle-label muted">Clear this on save</span></label>'
          : "") +
        "</div>"
      );
    }).join("");
  }

  function renderEngineInfo(eng) {
    const box = $("engine-info-box");
    box.innerHTML =
      '<div class="metric-box"><div class="k">Local engine version</div><div class="v">' + escapeHtml(eng.script_version || "Unknown") + "</div></div>" +
      '<div class="metric-box"><div class="k">Upstream tag</div><div class="v">' + escapeHtml(eng.release_tag || "Unknown") + "</div></div>" +
      '<div class="metric-box"><div class="k">Synced commit</div><div class="v">' + escapeHtml(eng.commit_sha || "Unknown") + "</div></div>" +
      '<div class="metric-box"><div class="k">Last synced</div><div class="v">' + escapeHtml(eng.synced_at || "Unknown") + "</div></div>";
  }

  // ---------------- 语法高亮终端Log渲染（含关键词安全高亮与智能贴底） ----------------

  function classifyLogLine(line) {
    if (/❌|Failed|Credential expired|HTTP\s*401|HTTP\s*403|error|revoked|not active/i.test(line)) return "is-err";
    if (/⚠️|warning|unfinished|Expiring soon|skipped/.test(line)) return "is-warn";
    if (/✅|all done|renewed|auto-renewed|Success/.test(line)) return "is-ok";
    if (/📊|👤|💰|🌱|══|╭─/.test(line)) return "is-head";
    return "";
  }

  function highlightLogText(text, kwLower) {
    const raw = String(text == null ? "" : text);
    if (!kwLower) return escapeHtml(raw);
    const lower = raw.toLowerCase();
    const len = kwLower.length;
    let out = "";
    let pos = 0;
    let hits = 0;
    const maxMarksPerLine = 64;
    while (pos < raw.length) {
      if (hits >= maxMarksPerLine) {
        out += escapeHtml(raw.slice(pos));
        break;
      }
      const idx = lower.indexOf(kwLower, pos);
      if (idx === -1) {
        out += escapeHtml(raw.slice(pos));
        break;
      }
      if (idx > pos) {
        out += escapeHtml(raw.slice(pos, idx));
      }
      out += '<mark class="log-hl">' + escapeHtml(raw.slice(idx, idx + len)) + "</mark>";
      pos = idx + len;
      hits += 1;
    }
    return out;
  }

  function updateLogFollowButton() {
    const followBtn = $("btn-log-follow");
    const con = $("log-viewer-console");
    if (!followBtn || !con) return;
    const needFollow = state.selectedRunWasRunning && !state.liveStickBottom && con.scrollHeight > con.clientHeight + 24;
    followBtn.classList.toggle("hidden", !needFollow);
  }

  function renderLogConsole(autoFollowBottom) {
    const el = $("log-viewer-console");
    const matchMeta = $("log-match-count");
    const clearBtn = $("btn-clear-log-search");
    if (clearBtn) clearBtn.classList.toggle("hidden", !state.logSearch);

    if (!state.liveLines.length) {
      if (matchMeta) matchMeta.textContent = "";
      el.innerHTML = '<div class="log-empty">Waiting for log output, or select a record on the left...</div>';
      updateLogFollowButton();
      return;
    }

    const kw = (state.logSearch || "").trim().toLowerCase();
    const filter = state.logFilter;
    const rows = [];

    for (let i = 0; i < state.liveLines.length; i++) {
      const text = state.liveLines[i];
      const cls = classifyLogLine(text);
      if (filter === "err" && cls !== "is-err" && cls !== "is-warn") continue;
      if (filter === "summary" && cls !== "is-head" && cls !== "is-ok" && cls !== "is-err") continue;
      if (kw && text.toLowerCase().indexOf(kw) === -1) continue;
      rows.push(
        '<div class="log-row ' + cls + '">' +
        '  <span class="log-ln">' + (i + 1) + "</span>" +
        '  <span class="log-txt">' + highlightLogText(text, kw) + "</span>" +
        "</div>"
      );
    }

    if (matchMeta) {
      if (kw || filter !== "all") {
        matchMeta.textContent = "Matched " + rows.length + " / " + state.liveLines.length + " lines";
      } else {
        matchMeta.textContent = "Total " + state.liveLines.length + " lines";
      }
    }

    if (!rows.length) {
      el.innerHTML = '<div class="log-empty">No log lines match the current filter.</div>';
      updateLogFollowButton();
      return;
    }

    const prevScrollTop = el.scrollTop;
    el.innerHTML = rows.join("");
    if (autoFollowBottom && state.liveStickBottom) {
      el.scrollTop = el.scrollHeight;
    } else if (!autoFollowBottom) {
      el.scrollTop = Math.min(prevScrollTop, Math.max(0, el.scrollHeight - el.clientHeight));
    }
    updateLogFollowButton();
  }

  async function loadRunsList(skipAutoOpen) {
    const seq = ++state.runsReqSeq;
    const res = await api("/api/runs?limit=50");
    if (seq !== state.runsReqSeq) return;
    state.runs = res.runs || [];
    renderTopActiveBanner(res.active_run);
    const list = $("runs-sidebar-list");
    if (!state.runs.length) {
      state.selectedRunId = null;
      state.selectedRunWasRunning = false;
      state.liveLines = [];
      state.liveOffset = 0;
      $("btn-log-stop").classList.add("hidden");
      $("btn-delete-run").classList.add("hidden");
      $("log-viewer-title").textContent = "No runs yet";
      $("log-viewer-meta").textContent = "Trigger a check-in or query on Overview to see live logs here";
      renderLogConsole(false);
      list.innerHTML = '<div class="muted" style="font-size:12.5px">No run records.</div>';
      return;
    }
    list.innerHTML = state.runs
      .map((r) => {
        const sm = STATUS_META[r.status] || [r.status, "badge-muted"];
        const isAct = Number(state.selectedRunId) === Number(r.id);
        const safeId = escapeHtml(r.id);
        return (
          '<button type="button" class="run-item' + (isAct ? " active" : "") + '" data-select-run="' + safeId + '">' +
          '  <div class="run-item-top"><strong>#' + safeId + " · " + escapeHtml(MODE_LABEL[r.mode] || r.mode) + "</strong>" +
          '  <span class="badge ' + sm[1] + '">' + escapeHtml(sm[0]) + "</span></div>" +
          '  <div class="account-meta-line">' + escapeHtml(r.started_at) + " · " + escapeHtml(TRIGGER_LABEL[r.trigger_type] || r.trigger_type) + "</div>" +
          '  <div class="account-meta-line">' + escapeHtml(r.target_masked) + " · Success " + escapeHtml(r.ok_accounts) + "/" + escapeHtml(r.total_accounts) + " · " + escapeHtml(formatDuration(r.duration_sec)) + "</div>" +
          "</button>"
        );
      })
      .join("");

    if (!skipAutoOpen && state.runs.length > 0) {
      const stillExists =
        state.selectedRunId != null &&
        state.runs.some((r) => Number(r.id) === Number(state.selectedRunId));
      const targetId = stillExists ? state.selectedRunId : state.runs[0].id;
      await openRunLog(targetId, true);
    }
  }

  async function openRunLog(runId, stayOnCurrentTab) {
    const numericId = Number(runId);
    if (!Number.isFinite(numericId) || numericId <= 0) return;

    if (!stayOnCurrentTab && state.tab !== "logs") {
      state.selectedRunId = numericId;
      switchTab("logs", { skipFetch: true });
      await loadRunsList(true);
      if (state.tab !== "logs" || state.selectedRunId !== numericId) return;
    }

    state.selectedRunId = numericId;
    state.selectedRunWasRunning = false;
    state.liveOffset = 0;
    state.liveLines = [];
    state.liveStickBottom = true;
    $("btn-delete-run").classList.add("hidden");
    stopLiveTimer();
    const seq = ++state.liveReqSeq;

    document.querySelectorAll(".run-item").forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.selectRun) === state.selectedRunId);
    });
    await pollSelectedRun(seq, true);
  }

  function formatRunMetaCompact(run) {
    const startRaw = String((run && run.started_at) || "").trim();
    const endRaw = String((run && run.finished_at) || "").trim();
    let spanText = startRaw || "-";
    if (startRaw && endRaw) {
      if (startRaw.length >= 19 && endRaw.length >= 19 && startRaw.slice(0, 10) === endRaw.slice(0, 10)) {
        // 同日省略年份与重复日期，确保 1280px 桌面终端头完整显示不截断
        spanText = startRaw.slice(5, 19) + "–" + endRaw.slice(11, 19);
      } else if (startRaw.length >= 16 && endRaw.length >= 16) {
        spanText = startRaw.slice(5, 16) + "–" + endRaw.slice(5, 16);
      } else {
        spanText = startRaw + "–" + endRaw;
      }
    } else if (startRaw.length >= 19) {
      spanText = startRaw.slice(5, 19);
    }
    const compact =
      spanText +
      " · Duration " + formatDuration(run && run.duration_sec) +
      " · Success " + ((run && run.ok_accounts) || 0) + "/" + ((run && run.total_accounts) || 0);
    const full =
      "Started: " + (startRaw || "-") +
      " ｜ Ended: " + (endRaw || "-") +
      " ｜ Duration：" + formatDuration(run && run.duration_sec) +
      " ｜ Success：" + ((run && run.ok_accounts) || 0) + "/" + ((run && run.total_accounts) || 0);
    return { compact, full };
  }

  async function pollSelectedRun(expectedSeq, isInitialLoad) {
    if (!state.selectedRunId) return;
    if (state.livePolling && !isInitialLoad) return;

    const reqSeq = expectedSeq != null ? expectedSeq : state.liveReqSeq;
    const reqRunId = state.selectedRunId;
    const reqOffset = state.liveOffset;
    state.livePolling = true;
    try {
      const res = await api("/api/runs/" + reqRunId + "/live?offset=" + reqOffset);
      // 丢弃切走任务或滞后返回的响应，杜绝跨任务Log串行污染
      if (reqSeq !== state.liveReqSeq || reqRunId !== state.selectedRunId) return;

      const hadRunning = state.selectedRunWasRunning;
      const isRunning = Boolean(res.running);
      state.selectedRunWasRunning = isRunning;

      if (Array.isArray(res.lines) && res.lines.length) {
        state.liveLines = state.liveLines.concat(res.lines);
      }
      if (typeof res.next_offset === "number" && res.next_offset >= state.liveOffset) {
        state.liveOffset = res.next_offset;
      }

      renderLogConsole(isRunning);
      if (isInitialLoad && !isRunning) {
        const con = $("log-viewer-console");
        if (con) con.scrollTop = 0;
      }

      if (isRunning) {
        $("log-viewer-title").textContent = "Run #" + reqRunId + " · live output";
        const m = res.meta || {};
        const startRaw = String(m.started_at || "");
        const startShort = startRaw.length >= 19 ? startRaw.slice(5, 19) : startRaw;
        const metaEl = $("log-viewer-meta");
        metaEl.textContent = (MODE_LABEL[m.mode] || m.mode || "Run") + " · " + (startShort || "just now") + " started";
        metaEl.title = "Mode: " + (MODE_LABEL[m.mode] || m.mode || "") + " ｜ Started at: " + (startRaw || "-");
        $("btn-log-stop").classList.remove("hidden");
        $("btn-delete-run").classList.add("hidden");
        if (!state.liveTimer && state.tab === "logs") {
          state.liveTimer = setInterval(() => {
            if (document.hidden || state.tab !== "logs") return;
            pollSelectedRun(state.liveReqSeq, false).catch(() => {});
          }, 1400);
        }
      } else {
        $("btn-log-stop").classList.add("hidden");
        $("btn-delete-run").classList.remove("hidden");
        stopLiveTimer();
        const run = res.run || {};
        const sm = STATUS_META[run.status] || [run.status || "Finished", "badge-muted"];
        $("log-viewer-title").textContent = "Run #" + reqRunId + " · " + sm[0];
        const metaInfo = formatRunMetaCompact(run);
        const metaEl = $("log-viewer-meta");
        metaEl.textContent = metaInfo.compact;
        metaEl.title = metaInfo.full;
        updateLogFollowButton();

        // 仅在“Running → 刚结束”跃迁时Refresh总览与历史列表，看历史记录不重复刷接口
        if (hadRunning) {
          loadOverview(true).catch(() => {});
          loadRunsList(true).catch(() => {});
        }
      }
    } finally {
      if (reqSeq === state.liveReqSeq) {
        state.livePolling = false;
      }
    }
  }

  // ---------------- 动作与事件绑定 ----------------

  async function triggerRun(mode, targetAccount, triggerBtn) {
    if (state.startingRun) return;
    state.startingRun = true;
    try {
      await withBusyButton(triggerBtn, "Starting...", async () => {
        const res = await api("/api/runs/start", {
          method: "POST",
          body: { mode: mode, target_account: targetAccount || "" },
        });
        showToast(res.message || "Run started");
        state.selectedRunId = res.run_id;
        switchTab("logs", { skipFetch: true });
        await loadRunsList(true);
        await openRunLog(res.run_id, true);
      });
    } catch (e) {
      showToast(e.message, true);
      if (e.status === 409 && e.data && e.data.active_run_id) {
        // 冲突时Refresh顶部Run状态条，方便用户直接跳去View正在Run的任务
        loadOverview(true).catch(() => {});
      }
    } finally {
      state.startingRun = false;
    }
  }

  async function stopActiveRun(triggerBtn) {
    try {
      await withBusyButton(triggerBtn, "Stopping...", async () => {
        const res = await api("/api/runs/stop", { method: "POST", body: {} });
        showToast(res.message || "Stop signal sent");
        loadOverview(true).catch(() => {});
      });
    } catch (e) {
      showToast(e.message, true);
    }
  }

  function startSmsCooldown(sec) {
    const btn = $("btn-send-sms");
    state.smsCountdown = sec;
    if (state.smsTimer) clearInterval(state.smsTimer);
    btn.disabled = true;
    btn.textContent = sec + " s to retry";
    state.smsTimer = setInterval(() => {
      state.smsCountdown -= 1;
      if (state.smsCountdown <= 0) {
        resetSmsTimer();
      } else {
        btn.textContent = state.smsCountdown + " s to retry";
      }
    }, 1000);
  }

  function validateTaskOptions() {
    const mpGap = Number($("opt-mp-gap").value);
    const actionGap = Number($("opt-action-gap").value);
    const makeupMax = Number($("opt-makeup-max").value);
    const timeoutMin = Number($("opt-timeout").value);
    const keepRuns = Number($("opt-keep-runs").value);

    if (!Number.isInteger(mpGap) || mpGap < 5 || mpGap > 180) {
      return { ok: false, message: "Mini-program chat interval must be an integer from 5 to 180 seconds" };
    }
    if (!Number.isFinite(actionGap) || actionGap < 1.0 || actionGap > 10.0) {
      return { ok: false, message: "Write action interval must be between 1.0 and 10.0 seconds" };
    }
    if (!Number.isInteger(makeupMax) || makeupMax < 0 || makeupMax > 31) {
      return { ok: false, message: "Max make-up cards must be an integer from 0 to 31" };
    }
    if (!Number.isInteger(timeoutMin) || timeoutMin < 5 || timeoutMin > 180) {
      return { ok: false, message: "Run timeout must be an integer from 5 to 180 minutes" };
    }
    if (!Number.isInteger(keepRuns) || keepRuns < 10 || keepRuns > 1000) {
      return { ok: false, message: "Run history must be an integer from 10 to 1000" };
    }
    return {
      ok: true,
      payload: {
        tasks: $("opt-tasks").value.trim(),
        skip_tasks: $("opt-skip-tasks").value.trim(),
        mp_gap: mpGap,
        action_gap: Math.round(actionGap * 10) / 10,
        makeup_max_per_run: makeupMax,
        run_timeout_minutes: timeoutMin,
        keep_runs: keepRuns,
        activity_chat_fallback: $("opt-activity-fallback").checked,
        activity_force_chat: $("opt-activity-force").checked,
        no_desktop: $("opt-no-desktop").checked,
      },
    };
  }

  function bindEvents() {
    $("btn-theme-toggle").onclick = toggleTheme;
    $("btn-login-theme").onclick = toggleTheme;

    $("btn-toggle-pwd").onclick = () => {
      const inp = $("login-password");
      const btn = $("btn-toggle-pwd");
      const showing = inp.type === "password";
      inp.type = showing ? "text" : "password";
      btn.setAttribute("aria-pressed", showing ? "true" : "false");
      btn.setAttribute("aria-label", showing ? "Hide password" : "Show password");
    };

    $("login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = $("login-submit");
      const errBox = $("login-error");
      const pwdInput = $("login-password");
      errBox.classList.add("hidden");
      if (!pwdInput.value) {
        errBox.textContent = "Enter the admin password";
        errBox.classList.remove("hidden");
        pwdInput.focus();
        return;
      }
      await withBusyButton(btn, "Signing in...", async () => {
        try {
          await api("/api/auth/login", {
            method: "POST",
            body: { password: pwdInput.value },
          });
          showToast("Welcome to the auto check-in console");
          enterAppView();
        } catch (e) {
          errBox.textContent = e.message;
          errBox.classList.remove("hidden");
          pwdInput.focus();
          pwdInput.select();
        }
      });
    });

    $("btn-logout").onclick = async () => {
      await withBusyButton($("btn-logout"), "Signing out...", async () => {
        try { await api("/api/auth/logout", { method: "POST", body: {} }); } catch (_) {}
        enterLoginView("");
      });
    };

    $("btn-logout-all").onclick = () => {
      openConfirmModal({
        title: "Sign out all sessions",
        desc: "Sign out all browsers and online sessions now?",
        extra: "This page will also sign out immediately; you will need the admin password to return.",
        confirmText: "Sign out all",
        danger: true,
        onConfirm: async () => {
          await api("/api/auth/logout-all", { method: "POST", body: {} });
          closeAllModals(true);
          enterLoginView("All sessions signed out; please sign in again");
        },
      });
    };

    // 统一确认弹窗提交
    $("btn-confirm-ok").onclick = async () => {
      if (state.modalBusy) return;
      const cb = state.confirmCallback;
      if (!cb) {
        closeModal("modal-confirm");
        return;
      }
      setModalBusy(true);
      const okBtn = $("btn-confirm-ok");
      const cancelBtn = $("btn-confirm-cancel");
      cancelBtn.disabled = true;
      try {
        await withBusyButton(okBtn, "Working...", async () => {
          await cb();
        });
        setModalBusy(false);
        closeModal("modal-confirm", true);
      } catch (e) {
        setModalBusy(false);
        showToast(e.message, true);
      } finally {
        cancelBtn.disabled = false;
      }
    };

    // 统一修Edit note弹窗交互
    $("remark-input").addEventListener("input", updateRemarkCounter);
    $("btn-remark-clear").onclick = () => {
      if (state.modalBusy) return;
      const inp = $("remark-input");
      inp.value = "";
      updateRemarkCounter();
      inp.focus();
    };
    $("remark-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (state.modalBusy || !state.remarkTargetId) return;
      const fb = $("remark-feedback");
      fb.classList.add("hidden");
      const newRemark = $("remark-input").value.trim();
      setModalBusy(true);
      try {
        await withBusyButton($("btn-remark-submit"), "Saving...", async () => {
          await api("/api/accounts/" + encodeURIComponent(state.remarkTargetId), {
            method: "PATCH",
            body: { remark: newRemark },
          });
        });
        setModalBusy(false);
        closeModal("modal-remark", true);
        showToast(newRemark ? "Account note updated" : "Account note cleared");
        await loadOverview(false);
      } catch (e) {
        setModalBusy(false);
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
      }
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = () => switchTab(btn.dataset.tab);
    });

    $("btn-refresh-view").onclick = () => switchTab(state.tab);
    $("btn-banner-stop").onclick = () => stopActiveRun($("btn-banner-stop"));
    $("btn-log-stop").onclick = () => stopActiveRun($("btn-log-stop"));
    $("btn-goto-schedule").onclick = () => switchTab("schedule");

    // Global登录：申请授权链接 → 打开官方登录页 → 轮询Result
    let intlLoginPolling = false;
    async function startIntlLogin() {
      if (intlLoginPolling) { showToast("Global login in progress; finish it in the opened page"); return; }
      try {
        const started = await api("/api/accounts/intl/start", { method: "POST", body: {} });
        window.open(started.auth_url, "_blank");
        showToast("Global login page opened; sign in with Google");
        intlLoginPolling = true;
        const deadline = Date.now() + (started.expires_in || 600) * 1000;
        const timer = setInterval(async () => {
          if (Date.now() > deadline) {
            clearInterval(timer); intlLoginPolling = false;
            showToast("Global login timed out; please try again", true);
            return;
          }
          try {
            const labelEl = $("intl-add-label");
            const polled = await api("/api/accounts/intl/poll", {
              method: "POST",
              body: { login_id: started.login_id, label: labelEl ? labelEl.value.trim() : "" },
            });
            if (polled.done) {
              clearInterval(timer); intlLoginPolling = false;
              if (polled.error) { showToast(polled.error, true); return; }
              showToast(polled.message || "Global account added");
              loadOverview(true).catch((e) => showToast(e.message, true));
            }
          } catch (e) { /* 单次轮询Failed忽略，继续等待 */ }
        }, 3000);
      } catch (e) {
        showToast(e.message, true);
      }
    }
    $("btn-export-magpie").onclick = async () => {
      try {
        const resp = await fetch("/api/accounts/export.json", { credentials: "same-origin" });
        if (!resp.ok) throw new Error(`Export failed (HTTP ${resp.status})`);
        const blob = await resp.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "workbuddy-accounts.json";
        a.click();
        URL.revokeObjectURL(url);
        showToast("Exported workbuddy-accounts.json for Magpie import. Keep the file private: it contains sign-in tokens.");
      } catch (e) {
        showToast(e.message, true);
      }
    };
    $("btn-goto-add-account").onclick = () => { switchTab("accounts"); startIntlLogin(); };
    $("btn-goto-logs").onclick = () => switchTab("logs");
    $("btn-reload-runs").onclick = () => loadRunsList(false).catch((e) => showToast(e.message, true));

    // 近 7 days left趋势柱图悬停/点击明细交互
    const trendChart = $("overview-trend-chart");
    if (trendChart) {
      const showDay = (target) => {
        const col = target && target.closest ? target.closest("[data-trend-idx]") : null;
        if (!col) return;
        const idx = Number(col.dataset.trendIdx);
        const item = state.trendItems[idx];
        if (!item) return;
        trendChart.querySelectorAll(".trend-col").forEach((c) => c.classList.toggle("active", c === col));
        const detailEl = $("trend-hover-detail");
        if (detailEl) detailEl.textContent = formatTrendDayDetail(item);
      };
      trendChart.addEventListener("mouseover", (ev) => showDay(ev.target));
      trendChart.addEventListener("focusin", (ev) => showDay(ev.target));
      trendChart.addEventListener("click", (ev) => showDay(ev.target));
    }

    // 账号排序与批量启停交互
    $("account-sort-select").addEventListener("change", (ev) => {
      state.accountSort = ev.target.value || "priority";
      renderAccountsManage((state.overview && state.overview.accounts) || []);
    });
    $("acc-select-all").addEventListener("change", (ev) => {
      const checked = Boolean(ev.target.checked);
      document.querySelectorAll("#accounts-manage-list [data-acc-select]").forEach((cb) => {
        const id = String(cb.dataset.accSelect || "");
        if (!id) return;
        cb.checked = checked;
        if (checked) state.selectedAccountIds.add(id);
        else state.selectedAccountIds.delete(id);
      });
      const visibleIds = Array.from(document.querySelectorAll("#accounts-manage-list [data-acc-select]")).map(
        (cb) => String(cb.dataset.accSelect || "")
      );
      updateBatchBar(visibleIds);
    });
    $("accounts-manage-list").addEventListener("change", (ev) => {
      const cb = ev.target.closest("[data-acc-select]");
      if (!cb) return;
      const id = String(cb.dataset.accSelect || "");
      if (!id) return;
      if (cb.checked) state.selectedAccountIds.add(id);
      else state.selectedAccountIds.delete(id);
      const visibleIds = Array.from(document.querySelectorAll("#accounts-manage-list [data-acc-select]")).map(
        (el) => String(el.dataset.accSelect || "")
      );
      updateBatchBar(visibleIds);
    });
    $("btn-batch-clear").onclick = () => {
      state.selectedAccountIds.clear();
      renderAccountsManage((state.overview && state.overview.accounts) || []);
    };

    const runBatchToggle = async (targetEnable, btn) => {
      if (state.batchBusy) return;
      const allAccounts = (state.overview && state.overview.accounts) || [];
      const targets = allAccounts.filter(
        (a) => state.selectedAccountIds.has(String(a.id)) && Boolean(a.enabled) !== targetEnable
      );
      if (!targets.length) {
        showToast(targetEnable ? "Selected accounts are already enabled" : "Selected accounts are already paused");
        return;
      }
      const otherBtn = targetEnable ? $("btn-batch-pause") : $("btn-batch-enable");
      const clearBtn = $("btn-batch-clear");
      const checkAll = $("acc-select-all");
      let okCnt = 0;
      let failCnt = 0;
      let authExpired = false;
      try {
        await withBusyButton(btn, targetEnable ? "Enabling..." : "Pausing...", async () => {
          state.batchBusy = true;
          if (otherBtn) otherBtn.disabled = true;
          if (clearBtn) clearBtn.disabled = true;
          if (checkAll) checkAll.disabled = true;
          document.querySelectorAll("#accounts-manage-list [data-acc-select]").forEach((el) => {
            el.disabled = true;
          });
          for (let i = 0; i < targets.length; i++) {
            try {
              await api("/api/accounts/" + encodeURIComponent(targets[i].id), {
                method: "PATCH",
                body: { enabled: targetEnable },
              });
              okCnt += 1;
            } catch (e) {
              if (e && e.status === 401) {
                authExpired = true;
                break;
              }
              failCnt += 1;
            }
          }
        });
        if (authExpired) return;
        state.selectedAccountIds.clear();
        if (failCnt > 0) {
          showToast("Done: " + okCnt + " accounts，Failed " + failCnt + " accounts", true);
        } else {
          showToast((targetEnable ? "Enabled " : "Paused ") + okCnt + " accounts");
        }
        await loadOverview(false);
      } finally {
        state.batchBusy = false;
        if (clearBtn) clearBtn.disabled = false;
        if (!authExpired) {
          renderAccountsManage((state.overview && state.overview.accounts) || []);
        }
      }
    };
    $("btn-batch-enable").onclick = () => runBatchToggle(true, $("btn-batch-enable"));
    $("btn-batch-pause").onclick = () => runBatchToggle(false, $("btn-batch-pause"));

    // 令牌到期预警横幅快捷按钮
    $("btn-expiry-refresh-all").onclick = () => triggerRun("refresh", "", $("btn-expiry-refresh-all"));
    $("btn-expiry-inspect").onclick = () => {
      const target = $("btn-expiry-inspect").dataset.targetFilter || "expiring";
      state.accountSearch = "";
      const inp = $("account-search-input");
      if (inp) inp.value = "";
      setAccountManageFilter(target);
      switchTab("accounts");
    };

    document.querySelectorAll("[data-quick-run]").forEach((btn) => {
      btn.onclick = () => triggerRun(btn.dataset.quickRun, "", btn);
    });

    // 总览页账号筛选
    document.querySelectorAll("#overview-account-filters .seg-btn").forEach((btn) => {
      btn.onclick = () => setOverviewAccountFilter(btn.dataset.ovFilter || "all");
    });

    // 账号页搜索与状态筛选
    document.querySelectorAll("#account-status-filters .filter-pill").forEach((btn) => {
      btn.onclick = () => setAccountManageFilter(btn.dataset.accFilter || "all");
    });
    $("account-search-input").addEventListener("input", (ev) => {
      state.accountSearch = ev.target.value || "";
      renderAccountsManage((state.overview && state.overview.accounts) || []);
    });
    $("btn-clear-account-search").onclick = () => {
      state.accountSearch = "";
      $("account-search-input").value = "";
      renderAccountsManage((state.overview && state.overview.accounts) || []);
      $("account-search-input").focus();
    };

    $("btn-open-sms-modal").onclick = () => startIntlLogin();
    // JSON file import: the file content is read here and sent as raw_text;
    // the server detects JSON (export format, plain array or single object)
    // and falls back to the text-line format otherwise.
    let importFileText = "";
    $("btn-open-import-modal").onclick = () => {
      $("import-feedback").classList.add("hidden");
      $("import-file").value = "";
      $("import-file-info").classList.add("hidden");
      importFileText = "";
      openModal("modal-import", $("import-raw"));
    };
    $("import-file").addEventListener("change", async () => {
      const file = $("import-file").files && $("import-file").files[0];
      const info = $("import-file-info");
      importFileText = "";
      if (!file) { info.classList.add("hidden"); return; }
      try {
        const content = await file.text();
        importFileText = content;
        let countText = "could not parse as JSON";
        try {
          const parsed = JSON.parse(content);
          const list = Array.isArray(parsed)
            ? parsed
            : (parsed && Array.isArray(parsed.accounts) ? parsed.accounts : [parsed]);
          countText = String(list.length) + " account" + (list.length === 1 ? "" : "s");
        } catch { /* not JSON; the server will try the text-line format */ }
        info.textContent = `Selected ${file.name} (${countText} in file)`;
        info.classList.remove("hidden");
      } catch (e) {
        info.textContent = "Could not read this file";
        info.classList.remove("hidden");
      }
    });

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.onclick = () => closeModal(btn.dataset.closeModal);
    });
    document.querySelectorAll(".modal-backdrop").forEach((bd) => {
      bd.addEventListener("click", (ev) => {
        if (ev.target === bd) closeModal(bd.id);
      });
    });

    // 全局键盘事件：弹窗焦点陷阱 + Escape + 视图快捷键
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Tab" && state.activeModalId) {
        trapModalFocus(ev);
        return;
      }
      if (ev.key === "Escape") {
        // 如果焦点在搜索框且有内容，优先一键Clear search词
        const activeEl = document.activeElement;
        if (activeEl === $("log-search-input") && state.logSearch) {
          state.logSearch = "";
          activeEl.value = "";
          renderLogConsole(false);
          return;
        }
        if (activeEl === $("account-search-input") && state.accountSearch) {
          state.accountSearch = "";
          activeEl.value = "";
          renderAccountsManage((state.overview && state.overview.accounts) || []);
          return;
        }
        if (state.activeModalId) {
          closeModal(state.activeModalId);
        }
        return;
      }
      if (state.activeModalId) return;
      if ($("app-view").classList.contains("hidden")) return;
      const tag = (ev.target && ev.target.tagName || "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (ev.key >= "1" && ev.key <= "5") {
        switchTab(TAB_ORDER[Number(ev.key) - 1]);
      } else if (ev.key === "r" || ev.key === "R") {
        switchTab(state.tab);
        showToast("View refreshed");
      }
    });

    // 页面切回前台时立即同步数据与时间轴指针（尊重弹窗与账号页操作守卫）
    document.addEventListener("visibilitychange", () => {
      if (document.hidden || $("app-view").classList.contains("hidden")) return;
      if (state.tab === "overview" || state.tab === "accounts") {
        if (!shouldPauseBackgroundOverviewPoll()) {
          loadOverview(true).catch(() => {});
        }
      } else if (state.tab === "logs" && state.selectedRunId && state.selectedRunWasRunning) {
        pollSelectedRun(state.liveReqSeq, false).catch(() => {});
      }
    });

    // 终端Log滚动追踪、过滤与搜索
    $("log-viewer-console").addEventListener("scroll", () => {
      const con = $("log-viewer-console");
      const gap = con.scrollHeight - con.scrollTop - con.clientHeight;
      state.liveStickBottom = gap <= 56;
      updateLogFollowButton();
    });
    $("btn-log-follow").onclick = () => {
      const con = $("log-viewer-console");
      state.liveStickBottom = true;
      con.scrollTop = con.scrollHeight;
      updateLogFollowButton();
    };

    document.querySelectorAll("#log-filter-pills .seg-btn").forEach((btn) => {
      btn.onclick = () => {
        state.logFilter = btn.dataset.logFilter || "all";
        document.querySelectorAll("#log-filter-pills .seg-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderLogConsole(false);
      };
    });
    $("log-search-input").addEventListener("input", (ev) => {
      state.logSearch = ev.target.value || "";
      if (state.logSearchDebounce) clearTimeout(state.logSearchDebounce);
      state.logSearchDebounce = setTimeout(() => {
        state.logSearchDebounce = null;
        renderLogConsole(false);
      }, 100);
    });
    $("btn-clear-log-search").onclick = () => {
      if (state.logSearchDebounce) {
        clearTimeout(state.logSearchDebounce);
        state.logSearchDebounce = null;
      }
      state.logSearch = "";
      $("log-search-input").value = "";
      renderLogConsole(false);
      $("log-search-input").focus();
    };

    // 通知策略分段切换 + 输入与Clear勾选防冲突联动
    document.querySelectorAll("#notify-policy-segment .policy-opt").forEach((btn) => {
      btn.onclick = () => setNotifyPolicyUI(btn.dataset.policy);
    });
    $("notify-fields-grid").addEventListener("input", (ev) => {
      const inp = ev.target.closest("[data-notify-input]");
      if (!inp || !inp.value.trim()) return;
      const box = inp.closest(".notify-field-box");
      const clr = box && box.querySelector("[data-notify-clear]");
      if (clr && clr.checked) clr.checked = false;
    });
    $("notify-fields-grid").addEventListener("change", (ev) => {
      const clr = ev.target.closest("[data-notify-clear]");
      if (!clr || !clr.checked) return;
      const box = clr.closest(".notify-field-box");
      const inp = box && box.querySelector("[data-notify-input]");
      if (inp) inp.value = "";
    });

    // 短信发码与登录（先清洗空格、横杠及 +86/0086/86 前缀，与后端 normalize_phone 对齐）
    $("btn-send-sms").onclick = async () => {
      const phone = normalizeCnPhone($("sms-phone").value);
      const fb = $("sms-feedback");
      fb.classList.add("hidden");
      if (!/^1[3-9]\d{9}$/.test(phone)) {
        fb.className = "alert alert-danger";
        fb.textContent = "Enter a valid 11-digit China mobile number (+86 optional)";
        fb.classList.remove("hidden");
        $("sms-phone").focus();
        return;
      }
      $("sms-phone").value = phone;
      $("btn-send-sms").disabled = true;
      $("btn-send-sms").textContent = "Sending...";
      try {
        const res = await api("/api/accounts/sms/send", { method: "POST", body: { phone: phone } });
        fb.className = "alert alert-ok";
        fb.textContent = res.message || "Code sent; check your SMS";
        fb.classList.remove("hidden");
        startSmsCooldown(60);
        $("sms-code").focus();
      } catch (e) {
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
        $("btn-send-sms").disabled = false;
        $("btn-send-sms").textContent = "Send code";
      }
    };

    $("sms-login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fb = $("sms-feedback");
      const btn = $("btn-sms-submit");
      const phone = normalizeCnPhone($("sms-phone").value);
      const code = $("sms-code").value.trim();
      fb.classList.add("hidden");
      if (!/^1[3-9]\d{9}$/.test(phone)) {
        fb.className = "alert alert-danger";
        fb.textContent = "Enter a valid 11-digit China mobile number (+86 optional)";
        fb.classList.remove("hidden");
        $("sms-phone").focus();
        return;
      }
      $("sms-phone").value = phone;
      if (!code) {
        fb.className = "alert alert-danger";
        fb.textContent = "Enter the SMS code you received";
        fb.classList.remove("hidden");
        $("sms-code").focus();
        return;
      }
      setModalBusy(true);
      try {
        await withBusyButton(btn, "Verifying login...", async () => {
          const res = await api("/api/accounts/sms/login", {
            method: "POST",
            body: {
              phone: phone,
              sms_code: code,
              remark: $("sms-remark").value.trim(),
              verify_refresh: $("sms-verify-refresh").checked,
            },
          });
          showToast(res.message || "Account saved");
          $("sms-code").value = "";
        });
        setModalBusy(false);
        closeModal("modal-sms", true);
        await loadOverview(false);
      } catch (e) {
        setModalBusy(false);
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
      }
    });

    $("import-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fb = $("import-feedback");
      // A chosen JSON file wins; otherwise use the pasted text.
      const source = (importFileText || $("import-raw").value || "").trim();
      fb.classList.add("hidden");
      if (!source) {
        fb.className = "alert alert-danger";
        fb.textContent = "Choose a JSON file or paste at least one credential line";
        fb.classList.remove("hidden");
        $("import-raw").focus();
        return;
      }
      setModalBusy(true);
      try {
        const res = await withBusyButton($("btn-import-submit"), "Validating import...", async () => {
          return api("/api/accounts/import", {
            method: "POST",
            body: {
              raw_text: source,
              remark: $("import-remark").value.trim(),
            },
          });
        });
        setModalBusy(false);
        await loadOverview(false);
        // Partial failures come back with ok:true plus an errors list;
        // keep the modal open so the user can see which entries failed.
        if (res.errors && res.errors.length) {
          fb.className = "alert alert-danger";
          fb.textContent = (res.message || "Import finished with errors") + ": " +
            res.errors.slice(0, 5).join("; ") +
            (res.errors.length > 5 ? `; ... and ${res.errors.length - 5} more` : "");
          fb.classList.remove("hidden");
          showToast(res.message || "Import finished with errors", true);
          return;
        }
        showToast(res.message || "Import succeeded");
        $("import-raw").value = "";
        $("import-remark").value = "";
        $("import-file").value = "";
        $("import-file-info").classList.add("hidden");
        importFileText = "";
        closeModal("modal-import", true);
      } catch (e) {
        setModalBusy(false);
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
      }
    });

    // 委托处理动态列表操作
    document.body.addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn || btn.disabled) return;
      if (btn.dataset.resetOvFilter) {
        setOverviewAccountFilter("all");
        return;
      }
      if (btn.dataset.resetAccFilter) {
        state.accountSearch = "";
        const inp = $("account-search-input");
        if (inp) inp.value = "";
        setAccountManageFilter("all");
        return;
      }
      if (btn.dataset.accRun) {
        triggerRun(btn.dataset.accRun, btn.dataset.accId, btn);
        return;
      }
      if (btn.dataset.openRun) {
        openRunLog(Number(btn.dataset.openRun), false).catch((e) => showToast(e.message, true));
        return;
      }
      if (btn.dataset.selectRun) {
        openRunLog(Number(btn.dataset.selectRun), true).catch((e) => showToast(e.message, true));
        return;
      }
      if (btn.dataset.accRefresh) {
        await withBusyButton(btn, "Renewing...", async () => {
          try {
            const res = await api("/api/accounts/" + encodeURIComponent(btn.dataset.accRefresh) + "/refresh", { method: "POST", body: {} });
            showToast(res.message || "Token renewed");
            await loadOverview(false);
          } catch (e) {
            showToast(e.message, true);
          }
        });
        return;
      }
      if (btn.dataset.accToggle) {
        const nextEnable = btn.dataset.curEnable !== "1";
        await withBusyButton(btn, nextEnable ? "Enabling..." : "Pausing...", async () => {
          try {
            await api("/api/accounts/" + encodeURIComponent(btn.dataset.accToggle), {
              method: "PATCH",
              body: { enabled: nextEnable },
            });
            showToast(nextEnable ? "Account enabled" : "Account paused");
            await loadOverview(false);
          } catch (e) {
            showToast(e.message, true);
          }
        });
        return;
      }
      if (btn.dataset.aliasTarget && btn.dataset.aliasCode) {
        appendTaskAliasToInput(btn.dataset.aliasTarget, btn.dataset.aliasCode);
        return;
      }
      if (btn.dataset.accCopy) {
        const accList = (state.overview && state.overview.accounts) || [];
        const targetAcc = accList.find((a) => String(a.id) === String(btn.dataset.accCopy));
        if (!targetAcc) {
          showToast("Account not found", true);
          return;
        }
        try {
          await copyTextSafe(buildMaskedAccountSummary(targetAcc));
          showToast("Masked account summary copied (no token plaintext)");
        } catch (_) {
          showToast("Clipboard access is blocked by the browser; check the browser environment", true);
        }
        return;
      }
      if (btn.dataset.accRemark) {
        openRemarkModal(btn.dataset.accRemark, btn.dataset.accMasked || "", btn.dataset.curRemark || "");
        return;
      }
      if (btn.dataset.accDelete) {
        const accId = btn.dataset.accDelete;
        const masked = btn.dataset.accMasked || "this account";
        openConfirmModal({
          title: "Delete account",
          desc: "Permanently delete account " + masked + " from the local vault?",
          extra: "All credentials for this account will be removed immediately; sign in again with Google to restore it.",
          confirmText: "Delete",
          danger: true,
          onConfirm: async () => {
            await api("/api/accounts/" + encodeURIComponent(accId), { method: "DELETE" });
            showToast("Account deleted");
            await loadOverview(false);
          },
        });
      }
    });

    // Scheduled计划保存与Restore recommended slots
    $("btn-add-schedule").onclick = () => {
      const count = document.querySelectorAll("#schedule-rows .schedule-row").length;
      if (count >= MAX_SCHEDULES) {
        showToast("At most " + MAX_SCHEDULES + " schedule slots are supported", true);
        return;
      }
      appendScheduleRow({ name: "Custom slot", time: "09:00", mode: "full", enabled: true });
      refreshSchedulePreview();
    };

    $("btn-reset-recommended-schedules").onclick = () => {
      const applyRecommended = () => {
        $("scheduler-enabled").checked = true;
        renderSchedulerForm({ enabled: true, schedules: RECOMMENDED_SCHEDULES });
        showToast("Recommended slots loaded (07:00 / 12:00 / 23:30); click Save schedule to apply");
      };
      const curCount = document.querySelectorAll("#schedule-rows .schedule-row").length;
      if (!curCount) {
        applyRecommended();
        return;
      }
      openConfirmModal({
        title: "Restore recommended slots",
        desc: "Replace the current schedule draft with the recommended slots (07:00 Morning check-in, 12:00 Midday catch-up, 23:30 Night window)?",
        extra: "This only updates the draft; click Save schedule to write it to the server.",
        confirmText: "Load recommended slots",
        tone: "info",
        onConfirm: async () => {
          applyRecommended();
        },
      });
    };

    $("btn-save-scheduler").onclick = async () => {
      const draft = collectScheduleDraft();
      if (draft.length > MAX_SCHEDULES) {
        showToast("At most " + MAX_SCHEDULES + " schedule slots are supported", true);
        return;
      }
      const timeRe = /^([01]\d|2[0-3]):([0-5]\d)$/;
      const enabledTimes = new Set();
      for (let i = 0; i < draft.length; i++) {
        if (!timeRe.test(draft[i].time)) {
          showToast("Slot " + (i + 1) + " has an invalid time; choose a valid 24-hour time", true);
          return;
        }
        if (draft[i].enabled) {
          if (enabledTimes.has(draft[i].time)) {
            showToast("Duplicate enabled time (" + draft[i].time + "); only one enabled slot per minute is allowed", true);
            return;
          }
          enabledTimes.add(draft[i].time);
        }
      }

      await withBusyButton($("btn-save-scheduler"), "Saving...", async () => {
        try {
          const res = await api("/api/config/scheduler", {
            method: "PUT",
            body: { enabled: $("scheduler-enabled").checked, schedules: draft },
          });
          showToast(res.message || "Schedule saved");
          if (res.scheduler) renderSchedulerForm(res.scheduler);
          await loadOverview(true);
        } catch (e) {
          showToast(e.message, true);
        }
      });
    };

    // 任务策略保存
    $("task-options-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const check = validateTaskOptions();
      if (!check.ok) {
        showToast(check.message, true);
        return;
      }
      await withBusyButton($("btn-save-task-options"), "Saving...", async () => {
        try {
          const res = await api("/api/config/task-options", {
            method: "PUT",
            body: check.payload,
          });
          showToast(res.message || "Policy saved");
        } catch (e) {
          showToast(e.message, true);
        }
      });
    });

    // 通知配置保存与测试
    $("notify-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const payload = { policy: $("notify-policy").value, clear_fields: [] };
      document.querySelectorAll("[data-notify-input]").forEach((el) => {
        const val = el.value.trim();
        if (val) payload[el.dataset.notifyInput] = val;
      });
      document.querySelectorAll("[data-notify-clear]").forEach((el) => {
        if (el.checked) payload.clear_fields.push(el.dataset.notifyClear);
      });
      await withBusyButton($("btn-save-notify"), "Saving...", async () => {
        try {
          const res = await api("/api/config/notify", { method: "PUT", body: payload });
          showToast(res.message || "Notification settings saved");
          renderNotifyForm(res.notify || {});
          loadOverview(true).catch(() => {});
        } catch (e) {
          showToast(e.message, true);
        }
      });
    });

    $("btn-test-notify").onclick = async () => {
      const box = $("notify-test-result");
      box.classList.add("hidden");
      await withBusyButton($("btn-test-notify"), "Sending test...", async () => {
        try {
          const res = await api("/api/notify/test", { method: "POST", body: {} });
          const lines = (res.results || []).map((x) => (x.ok ? "Success：" : "Failed：") + x.channel + "（" + x.message + "）");
          box.className = "alert " + (res.ok ? "alert-ok" : "alert-danger");
          box.textContent = (res.message || "") + (lines.length ? " — " + lines.join("；") : "");
          box.classList.remove("hidden");
        } catch (e) {
          box.className = "alert alert-danger";
          box.textContent = e.message;
          box.classList.remove("hidden");
        }
      });
    };

    // 上游引擎检查与更新
    $("btn-check-engine").onclick = async () => {
      const box = $("engine-update-msg");
      box.classList.add("hidden");
      await withBusyButton($("btn-check-engine"), "Checking...", async () => {
        try {
          const res = await api("/api/engine/check-update", { method: "POST", body: {} });
          const rem = res.remote || {};
          box.className = "alert alert-ok";
          box.textContent = res.has_update
            ? "Upstream update found: " + (rem.release_tag || rem.commit_sha) + "（" + (rem.commit_message || "") + "）"
            : "Local engine is already at the latest upstream commit (" + (rem.commit_sha || "") + "）";
          box.classList.remove("hidden");
        } catch (e) {
          box.className = "alert alert-danger";
          box.textContent = e.message;
          box.classList.remove("hidden");
        }
      });
    };

    $("btn-update-engine").onclick = () => {
      openConfirmModal({
        title: "Safely update upstream engine",
        desc: "Pull the latest upstream check-in script and replace after validation?",
        extra: "Syntax and entry-point checks run before updating; on failure the old version is kept and rolled back.",
        confirmText: "Pull update",
        tone: "info",
        onConfirm: async () => {
          const box = $("engine-update-msg");
          box.classList.add("hidden");
          try {
            const res = await api("/api/engine/update", { method: "POST", body: {} });
            box.className = "alert alert-ok";
            box.textContent = res.message || "Update succeeded";
            box.classList.remove("hidden");
            if (res.engine) renderEngineInfo(res.engine);
            showToast(res.message || "Engine updated");
            loadOverview(true).catch(() => {});
          } catch (e) {
            box.className = "alert alert-danger";
            box.textContent = e.message;
            box.classList.remove("hidden");
            throw e;
          }
        },
      });
    };

    // 修改密码
    $("password-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const op = $("pwd-old").value;
      const np = $("pwd-new").value;
      const cp = $("pwd-confirm").value;
      if (!op) {
        showToast("Enter the current password", true);
        $("pwd-old").focus();
        return;
      }
      if (np.length < 8) {
        showToast("New password must be at least 8 characters", true);
        $("pwd-new").focus();
        return;
      }
      if (np === op) {
        showToast("New password must differ from the current password", true);
        $("pwd-new").focus();
        return;
      }
      if (np !== cp) {
        showToast("The two new passwords do not match", true);
        $("pwd-confirm").focus();
        return;
      }
      await withBusyButton($("btn-save-password"), "Updating password...", async () => {
        try {
          await api("/api/auth/password", {
            method: "POST",
            body: { old_password: op, new_password: np },
          });
          $("pwd-old").value = "";
          $("pwd-new").value = "";
          $("pwd-confirm").value = "";
          enterLoginView("Password changed; sign in with the new password");
        } catch (e) {
          showToast(e.message, true);
        }
      });
    });

    // 导出脱敏Log（纯前端 Blob 下载，零外链且离线可用）
    $("btn-export-log").onclick = () => {
      if (!state.selectedRunId || !state.liveLines.length) {
        showToast("No log content to export", true);
        return;
      }
      try {
        const header = [
          "# WorkBuddy Auto Check-in Panel · masked run log export",
          "# Run ID: #" + state.selectedRunId,
          "# Exported (Ho Chi Minh time): " + getBeijingDateKey(0).date + " " + getBeijingDateParts().text,
          "# Lines: " + state.liveLines.length,
          "------------------------------------------------------------",
          "",
        ].join("\n");
        const content = header + state.liveLines.join("\n") + "\n";
        const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "workbuddy-run-" + state.selectedRunId + "-" + getBeijingDateKey(0).date.replace(/-/g, "") + ".txt";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast("Masked log exported (" + state.liveLines.length + " lines)");
      } catch (_) {
        showToast("Log export failed; use Copy all instead", true);
      }
    };

    // Delete单条已完成执行记录（兼容后端新接口，老版本优雅降级提示）
    $("btn-delete-run").onclick = () => {
      if (!state.selectedRunId) return;
      if (state.selectedRunWasRunning) {
        showToast("A running task cannot be deleted; stop it or wait for it to finish", true);
        return;
      }
      const delId = state.selectedRunId;
      openConfirmModal({
        title: "Delete run record",
        desc: "Permanently delete run #" + delId + " and its log?",
        extra: "This cannot be undone; the account vault and synced credits are not affected.",
        confirmText: "Delete",
        danger: true,
        onConfirm: async () => {
          try {
            const res = await api("/api/runs/" + encodeURIComponent(delId), { method: "DELETE" });
            showToast(res.message || "Deleted run #" + delId);
            state.selectedRunId = null;
            state.liveLines = [];
            state.liveOffset = 0;
            await loadRunsList(false);
            loadOverview(true).catch(() => {});
          } catch (e) {
            if (e.status === 405) {
              throw new Error("This server version cannot delete single run records yet");
            }
            throw e;
          }
        },
      });
    };

    // Clear已完成历史Log
    $("btn-clear-runs").onclick = () => {
      const completedCount = state.runs.filter((r) => r.status !== "running").length;
      if (!completedCount) {
        showToast("No completed history to clear");
        return;
      }
      openConfirmModal({
        title: "Clear completed history",
        desc: "Clear all finished run history and logs?",
        extra: "Running tasks are kept; accounts, schedule and notification settings are not affected.",
        confirmText: "Clear history",
        danger: true,
        onConfirm: async () => {
          try {
            const res = await api("/api/runs/clear", { method: "POST", body: {} });
            showToast(res.message || "Completed history cleared");
            state.selectedRunId = null;
            state.liveLines = [];
            state.liveOffset = 0;
            await loadRunsList(false);
            loadOverview(true).catch(() => {});
          } catch (e) {
            if (e.status === 404 || e.status === 405) {
              throw new Error("This server version cannot clear history in one tap yet");
            }
            throw e;
          }
        },
      });
    };

    // Copy allLog（含纯 HTTP 降级支持）
    $("btn-copy-log").onclick = async () => {
      const text = state.liveLines.join("\n");
      if (!text) {
        showToast("No log to copy", true);
        return;
      }
      try {
        await copyTextSafe(text);
        showToast("Full run log copied (" + state.liveLines.length + " lines)");
      } catch (_) {
        showToast("Clipboard access is blocked by the browser; select and copy manually", true);
      }
    };
  }

  async function boot() {
    initTheme();
    renderTaskAliasCheatSheet();
    bindEvents();
    try {
      const st = await api("/api/auth/status");
      if (st.authenticated) {
        enterAppView();
      } else {
        enterLoginView("");
      }
    } catch (e) {
      enterLoginView(e.message);
    }
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
