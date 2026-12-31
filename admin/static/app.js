(() => {
  'use strict';

  const POLL_MS = 5000;
  const VIEWS = ['overview', 'services', 'attackers', 'sessions', 'events'];
  const VIEW_META = {
    overview: { eyebrow: '监控台 / 概览', title: '概览', sub: '蜜罐、回调与会话的实时态势' },
    services: { eyebrow: '监控台 / 运行状态', title: '运行状态', sub: '蜜罐、C2 与回调监听器的运行健康' },
    attackers: { eyebrow: '监控台 / 攻击来源', title: '攻击来源', sub: '按来源 IP 聚合的探测、信标、会话与审计行为' },
    sessions: { eyebrow: '监控台 / 会话与结果', title: '会话与结果', sub: 'C2 会话、Shell 回调与取证证据' },
    events: { eyebrow: '监控台 / 事件与访问', title: '事件与访问', sub: '所有蜜罐请求、C2 事件、审计与回调的统一时间线' }
  };
  const SEVERITY = {
    critical: { label: '严重', cls: 'critical' },
    high: { label: '高危', cls: 'high' },
    medium: { label: '中危', cls: 'medium' },
    info: { label: '信息', cls: 'info' }
  };
  const SCOPE = {
    external: { label: '外部', cls: 'amber' },
    internal: { label: '内部', cls: 'blue' },
    loopback: { label: '本机', cls: 'gray' },
    unknown: { label: '未知', cls: 'gray' }
  };
  const STATUS = {
    running: { label: '运行中', cls: 'running' },
    restarting: { label: '重启中', cls: 'restarting' },
    paused: { label: '已暂停', cls: 'paused' },
    stopped: { label: '已停止', cls: 'stopped' },
    dead: { label: '异常', cls: 'dead' },
    missing: { label: '未找到', cls: 'missing' }
  };
  const KIND_LABELS = {
    beacon: '载荷信标',
    c2_handshake: 'C2 握手',
    c2_handshake_refused: '握手被拒',
    c2_implant: '植入体上线',
    c2_result: '任务结果',
    c2_rejected: '任务被拒',
    web_terminal: 'Web 终端命令',
    session_terminated: '会话中断',
    c2_unauth: 'C2 请求',
    honeypot_request: '蜜罐请求',
    billing_audit: '审计事件',
    billing_access: 'SDK 访问',
    shell_session: 'Shell 会话',
    shell_probe: 'Shell 探测'
  };
  const KIND_OPTIONS = Object.keys(KIND_LABELS);
  const SHELL_STATE = {
    running: '运行中', 'auto-ran': '已执行', seen: '已认证', probe: '探测连接', expired: '已过期'
  };
  const ICON_PATHS = {
    grid: '<rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/>',
    server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h4M11 16.5h4"/>',
    radar: '<circle cx="12" cy="12" r="7.5"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/><circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none"/>',
    terminal: '<rect x="2.5" y="4" width="19" height="16" rx="2.5"/><path d="m7 9 3 3-3 3M12.5 15H17"/>',
    list: '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
    shield: '<path d="M12 3 4.5 6v5.5c0 4.5 3 7.5 7.5 9.5 4.5-2 7.5-5 7.5-9.5V6L12 3Z"/><path d="m9 12 2 2 4-4"/>',
    code: '<path d="m8 7-5 5 5 5M16 7l5 5-5 5M14 4l-4 16"/>',
    package: '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9L12 3Z"/><path d="m4.5 7.5 7.5 4 7.5-4M12 11.5V21"/>',
    layers: '<path d="m12 3 9 5-9 5-9-5 9-5ZM3 12l9 5 9-5M3 16l9 5 9-5"/>',
    form: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 8h10M7 12h4M7 16h7"/><path d="M16 12h1M16 16h1"/>',
    card: '<rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6.5 15h4"/>',
    radio: '<circle cx="12" cy="12" r="2"/><path d="M7.5 7.5a6.4 6.4 0 0 0 0 9M16.5 7.5a6.4 6.4 0 0 1 0 9M4.5 4.5a10.6 10.6 0 0 0 0 15M19.5 4.5a10.6 10.6 0 0 1 0 15"/>',
    arrowUpRight: '<path d="M7 17 17 7M8 7h9v9"/>',
    close: '<path d="m6 6 12 12M18 6 6 18"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.6-4M4 5v4h4M4 13a8 8 0 0 0 14.6 4M20 19v-4h-4"/>',
    alert: '<path d="M10.3 4.3 2.7 17.5A1.6 1.6 0 0 0 4.1 20h15.8a1.6 1.6 0 0 0 1.4-2.5L13.7 4.3a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 16.5h.01"/>',
    check: '<path d="m5 12 4.5 4.5L19 7"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4.5 20a7.5 7.5 0 0 1 15 0"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
    activity: '<path d="M3 12h4l2.5-7 5 14 2.5-7h4"/>',
    copy: '<rect x="8" y="8" width="11" height="11" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
    chevron: '<path d="m9 6 6 6-6 6"/>',
    inbox: '<path d="M4 5h16v14H4zM4 13h4l1.5 2h5L16 13h4"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M16 7l2 2M18 5l2 2"/>'
  };
  const SERVICE_ICONS = {
    'unpatched-advisory': 'alert',
    'keyless-ops-repository': 'package',
    'pickled-backups': 'layers',
    'shadowed-bytecode': 'code',
    'stateful-form': 'form',
    'billing-sdk': 'card',
    c2: 'server',
    'shell-listener': 'terminal'
  };

  const state = {
    user: null,
    snapshot: null,
    error: null,
    lastErrorAt: null,
    refreshing: false,
    paused: false,
    nextRefreshAt: 0,
    activeView: 'overview',
    filters: {
      attackerSearch: '',
      attackerScope: 'all',
      sessionTab: 'c2',
      eventKind: 'all',
      eventSeverity: 'all',
      eventSearch: '',
      eventExternalOnly: false
    },
    drawer: null,
    terms: {},
    shellTranscripts: {},
    terminatedSessions: new Set(),
    countdownTimer: null,
    toastTimer: null,
    lastFocus: null
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  function esc(value) {
    return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
  }

  function icon(name, size = 18) {
    return `<svg class="ico" viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${ICON_PATHS[name] || ICON_PATHS.info}</svg>`;
  }

  function pad2(value) {
    return String(value).padStart(2, '0');
  }

  function parseDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function fmtDateTime(value) {
    const date = parseDate(value);
    if (!date) return '—';
    return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
  }

  function fmtTime(value) {
    const date = parseDate(value);
    if (!date) return '—';
    return `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
  }

  function fmtClock(value) {
    const date = parseDate(value);
    if (!date) return '—';
    return `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
  }

  function fmtAgo(value) {
    const date = parseDate(value);
    if (!date) return '—';
    const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
    if (seconds < 5) return '刚刚';
    if (seconds < 60) return `${seconds} 秒前`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
    if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
    return `${Math.floor(seconds / 86400)} 天前`;
  }

  function fmtDuration(seconds) {
    if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) return '—';
    const total = Math.max(0, Math.floor(Number(seconds)));
    if (total < 60) return `${total} 秒`;
    if (total < 3600) return `${Math.floor(total / 60)} 分钟`;
    if (total < 86400) return `${Math.floor(total / 3600)} 小时 ${Math.floor((total % 3600) / 60)} 分`;
    return `${Math.floor(total / 86400)} 天 ${Math.floor((total % 86400) / 3600)} 小时`;
  }

  function shortId(value, size = 12) {
    const text = String(value || '');
    return text.length > size ? `${text.slice(0, size)}…` : text;
  }

  function safeUrl(value) {
    try {
      const url = new URL(String(value), window.location.origin);
      return (url.protocol === 'http:' || url.protocol === 'https:') ? url.href : '#';
    } catch (_error) {
      return '#';
    }
  }

  function severityBadge(severity) {
    const item = SEVERITY[severity] || SEVERITY.info;
    return `<span class="badge badge--sev-${item.cls}">${esc(item.label)}</span>`;
  }

  function scopeBadge(scope) {
    const item = SCOPE[scope] || SCOPE.unknown;
    return `<span class="badge badge--${item.cls}">${esc(item.label)}</span>`;
  }

  function statusPill(status) {
    const item = STATUS[status] || { label: status || '未知', cls: 'missing' };
    return `<span class="status-pill status-pill--${item.cls}"><span class="status-dot" aria-hidden="true"></span>${esc(item.label)}</span>`;
  }

  function kindLabel(kind) {
    return KIND_LABELS[kind] || kind || '事件';
  }

  function serviceName(source) {
    const service = (state.snapshot && state.snapshot.services || []).find((item) => item.id === source);
    return service ? service.name_zh : (source || '未知来源');
  }

  function eventSummaryLine(event) {
    return event.summary || `${kindLabel(event.kind)}${event.path ? ` · ${event.path}` : ''}`;
  }

  async function api(path, options = {}) {
    const request = {
      credentials: 'same-origin',
      ...options,
      headers: { ...(options.headers || {}) }
    };
    const response = await fetch(path, request);
    let data = null;
    try {
      data = await response.json();
    } catch (_error) {
      data = null;
    }
    return { response, data };
  }

  function parseHash() {
    const raw = (window.location.hash || '').replace(/^#\/?/, '').split('?')[0];
    return VIEWS.includes(raw) ? raw : null;
  }

  function currentView() {
    return parseHash() || 'overview';
  }

  function setLoginError(message) {
    const element = $('#login-error');
    if (!element) return;
    element.textContent = message || '';
    element.hidden = !message;
  }

  function setLoginNotice(message) {
    const element = $('#login-notice');
    if (!element) return;
    element.textContent = message || '';
    element.hidden = !message;
  }

  function showBoot() {
    const boot = $('#boot');
    if (boot) boot.hidden = false;
  }

  function hideBoot() {
    const boot = $('#boot');
    if (!boot) return;
    boot.classList.add('is-hiding');
    window.setTimeout(() => {
      boot.hidden = true;
    }, 220);
  }

  function showLogin(notice = '') {
    stopPolling();
    state.user = null;
    state.refreshing = false;
    state.terms = {};
    state.shellTranscripts = {};
    state.terminatedSessions = new Set();
    closeDrawer(true);
    const login = $('#login-view');
    const consoleView = $('#console-view');
    if (login) login.hidden = false;
    if (consoleView) consoleView.hidden = true;
    if (notice) setLoginNotice(notice);
    hideBoot();
    window.setTimeout(() => {
      const input = $('#login-username');
      if (input && !login.hidden) input.focus();
    }, 50);
  }

  function showConsole() {
    const login = $('#login-view');
    const consoleView = $('#console-view');
    if (login) login.hidden = true;
    if (consoleView) consoleView.hidden = false;
    hideBoot();
  }

  function setBusy(button, busy, label) {
    if (!button) return;
    button.disabled = busy;
    button.classList.toggle('is-busy', busy);
    const labelEl = label ? $('.btn-label', button) : null;
    if (labelEl && label !== undefined) labelEl.textContent = label;
  }

  function initLogin() {
    const form = $('#login-form');
    const username = $('#login-username');
    const password = $('#login-password');
    const toggle = $('#login-password-toggle');
    const submit = $('#login-submit');
    if (toggle) {
      toggle.addEventListener('click', () => {
        const visible = password.type === 'text';
        password.type = visible ? 'password' : 'text';
        toggle.classList.toggle('is-visible', !visible);
        toggle.setAttribute('aria-pressed', String(!visible));
        toggle.setAttribute('aria-label', visible ? '显示密码' : '隐藏密码');
        toggle.title = visible ? '显示密码' : '隐藏密码';
      });
    }
    if (!form) return;
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (submit && submit.disabled) return;
      const name = (username.value || '').trim();
      const pass = password.value || '';
      setLoginError('');
      setLoginNotice('');
      if (!name || !pass) {
        setLoginError('请输入用户名和密码。');
        (!name ? username : password).focus();
        return;
      }
      const label = $('#login-submit-label');
      const originalLabel = label ? label.textContent : '登录控制台';
      if (submit) {
        submit.disabled = true;
        submit.classList.add('is-busy');
      }
      if (label) label.textContent = '正在验证…';
      try {
        const { response, data } = await api('/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: name, password: pass })
        });
        if (!response.ok) {
          if (response.status === 429) {
            const retry = Number(response.headers.get('Retry-After') || 60);
            setLoginError(`尝试次数过多，请在 ${Math.max(1, retry)} 秒后重试。`);
          } else if (response.status === 401) {
            setLoginError('用户名或密码不正确，请重试。');
          } else {
            setLoginError((data && data.message) || '登录失败，请稍后重试。');
          }
          password.focus();
          password.select();
          return;
        }
        password.value = '';
        state.error = null;
        state.user = (data && data.username) || name;
        const requested = parseHash();
        state.activeView = requested || 'overview';
        if (!requested) {
          window.history.replaceState(null, '', '#/overview');
        }
        showConsole();
        updateChrome();
        startPolling();
        await refreshSnapshot({ initial: true });
      } catch (_error) {
        setLoginError('无法连接管理端，请检查网络后重试。');
      } finally {
        if (submit) {
          submit.disabled = false;
          submit.classList.remove('is-busy');
        }
        if (label) label.textContent = originalLabel;
      }
    });
  }

  function startPolling() {
    stopPolling();
    state.nextRefreshAt = Date.now() + POLL_MS;
    state.countdownTimer = window.setInterval(tick, 500);
    updateCountdown();
  }

  function stopPolling() {
    if (state.countdownTimer) {
      window.clearInterval(state.countdownTimer);
      state.countdownTimer = null;
    }
  }

  function tick() {
    if (!state.user) return;
    const now = Date.now();
    if (!state.paused && now >= state.nextRefreshAt) {
      state.nextRefreshAt = now + POLL_MS;
      if (!document.hidden) refreshSnapshot({ auto: true });
    }
    updateCountdown();
    updateLive();
  }

  function updateCountdown() {
    const element = $('#refresh-countdown');
    if (!element) return;
    if (!state.user) {
      element.textContent = '—';
      return;
    }
    if (state.paused) {
      element.textContent = '自动刷新已暂停';
      return;
    }
    const seconds = Math.max(0, Math.ceil((state.nextRefreshAt - Date.now()) / 1000));
    element.textContent = `${seconds}s 后刷新`;
  }

  function updateLive() {
    const pill = $('#live-indicator');
    const label = $('#live-state');
    if (!pill || !label) return;
    let mode = 'connecting';
    let text = '正在连接';
    if (state.error) {
      mode = 'error';
      text = '连接中断';
    } else if (state.snapshot && state.snapshot.stale) {
      mode = 'stale';
      text = '数据过期';
    } else if (state.paused) {
      mode = 'paused';
      text = '已暂停';
    } else if (state.snapshot) {
      mode = 'live';
      text = '实时';
    }
    pill.dataset.state = mode;
    label.textContent = text;
  }

  function updatePauseButton() {
    const button = $('#refresh-pause');
    if (!button) return;
    const label = $('.btn-label', button);
    button.setAttribute('aria-pressed', String(state.paused));
    button.setAttribute('aria-label', state.paused ? '继续自动刷新' : '暂停自动刷新');
    button.title = state.paused ? '继续自动刷新' : '暂停自动刷新';
    if (label) label.textContent = state.paused ? '继续' : '暂停';
  }

  function updateCollectorSide() {
    const stateEl = $('#side-collector-state');
    const text = $('#side-collector-state-text');
    const line = $('#side-collector-line');
    const sub = $('#side-collector-sub');
    if (!stateEl || !text || !line || !sub) return;
    if (!state.snapshot) {
      stateEl.dataset.state = state.error ? 'error' : 'idle';
      text.textContent = state.error ? '连接异常' : '等待数据';
      line.textContent = state.error ? '采集器暂不可用' : '尚无采集快照';
      sub.textContent = state.error || '—';
      return;
    }
    const snapshot = state.snapshot;
    const stale = Boolean(snapshot.stale);
    stateEl.dataset.state = stale ? 'warn' : 'ok';
    text.textContent = stale ? '数据过期' : '正常';
    line.textContent = `最近采集 ${fmtAgo(snapshot.generated_at)}`;
    sub.textContent = `事件 ${snapshot.summary.events_total} · 来源 ${snapshot.summary.attackers_total}`;
  }

  function updateChrome() {
    const meta = VIEW_META[state.activeView] || VIEW_META.overview;
    const eyebrow = $('#page-eyebrow');
    const title = $('#page-title');
    const sub = $('#page-sub');
    if (eyebrow) eyebrow.textContent = meta.eyebrow;
    if (title) title.textContent = meta.title;
    if (sub) sub.textContent = meta.sub;
    $$('.nav-item').forEach((item) => {
      const active = item.dataset.nav === state.activeView;
      item.classList.toggle('is-active', active);
      if (active) item.setAttribute('aria-current', 'page');
      else item.removeAttribute('aria-current');
    });
    const name = state.user || '—';
    const operator = $('#operator-name');
    const avatar = $('#operator-avatar');
    if (operator) operator.textContent = name;
    if (avatar) avatar.textContent = name.slice(0, 1).toUpperCase() || '·';
    const version = state.snapshot && state.snapshot.server ? state.snapshot.server.console_version : null;
    const sideVersion = $('#side-version');
    const footerVersion = $('#footer-version');
    if (sideVersion) sideVersion.textContent = version ? `ArtexPot Console v${version}` : 'ArtexPot Console';
    if (footerVersion) footerVersion.textContent = version ? `v${version}` : '';
    const lastUpdated = $('#last-updated');
    if (lastUpdated) {
      lastUpdated.textContent = state.snapshot ? fmtTime(state.snapshot.generated_at) : '—';
      if (state.snapshot) lastUpdated.title = fmtDateTime(state.snapshot.generated_at);
    }
    updateCollectorSide();
    updateLive();
    updateCountdown();
    updatePauseButton();
    renderBanners();
  }

  function renderBanners() {
    const root = $('#banners');
    if (!root) return;
    const parts = [];
    if (state.error) {
      parts.push(`<div class="banner banner--error" data-testid="error-banner" role="alert">${icon('alert', 18)}<div class="banner-text"><strong>无法刷新监控数据</strong><span>${esc(state.error)}</span></div><button type="button" class="banner-action" data-action="retry-snapshot">重试</button></div>`);
    }
    if (state.snapshot && state.snapshot.stale) {
      parts.push(`<div class="banner banner--warn" data-testid="stale-banner" role="status">${icon('clock', 18)}<div class="banner-text"><strong>采集器数据已过期</strong><span>快照已有 ${esc(state.snapshot.age_seconds ?? '—')} 秒未更新，当前展示的是最近一次采集结果。</span></div></div>`);
    }
    if (state.snapshot && state.snapshot.summary && state.snapshot.summary.health !== 'ok') {
      parts.push(`<div class="banner banner--warn" data-testid="degraded-banner" role="status">${icon('alert', 18)}<div class="banner-text"><strong>部分服务未运行</strong><span>${esc(state.snapshot.summary.services_up)}/${esc(state.snapshot.summary.services_total)} 个服务在线，请检查运行状态页。</span></div></div>`);
    }
    root.innerHTML = parts.join('');
  }

  function showToast(message, tone = 'info') {
    const element = $('#toast');
    if (!element) return;
    if (state.toastTimer) window.clearTimeout(state.toastTimer);
    element.textContent = message;
    element.className = `toast toast--${tone} is-visible`;
    state.toastTimer = window.setTimeout(() => {
      element.classList.remove('is-visible');
    }, 2800);
  }

  async function refreshSnapshot(options = {}) {
    if (state.refreshing || !state.user) return;
    state.refreshing = true;
    try {
      const { response, data } = await api('/api/snapshot');
      if (response.status === 401) {
        state.snapshot = null;
        state.error = null;
        showLogin('会话已过期，请重新登录。');
        return;
      }
      if (!response.ok) {
        const message = (data && data.error === 'collector_unavailable')
          ? '采集器尚未生成首个快照，请稍候重试。'
          : ((data && data.message) || `管理端返回 ${response.status}`);
        throw new Error(message);
      }
      state.snapshot = data;
      state.error = null;
      state.lastErrorAt = null;
      state.nextRefreshAt = Date.now() + POLL_MS;
      renderAll({ preserveFocus: true });
      if (state.drawer && state.drawer.type === 'terminal') {
        if (!state.drawer.readonly) updateTerminalUi(false);
      } else if (state.drawer && state.drawer.type === 'shell') ensureShellTranscript();
      if (options.manual) showToast('数据已刷新', 'success');
    } catch (error) {
      state.error = error && error.message ? error.message : '无法获取最新监控数据';
      state.lastErrorAt = Date.now();
      if (options.initial) {
        renderAll({ preserveFocus: false });
      } else {
        updateChrome();
      }
      if (options.manual) showToast(`刷新失败：${state.error}`, 'error');
    } finally {
      state.refreshing = false;
      updateChrome();
    }
  }

  function withFocusPreserved(callback) {
    const active = document.activeElement;
    const focusId = active && active.id ? active.id : null;
    let selectionStart = null;
    let selectionEnd = null;
    if (active && typeof active.selectionStart === 'number') {
      selectionStart = active.selectionStart;
      selectionEnd = active.selectionEnd;
    }
    callback();
    if (focusId) {
      const target = document.getElementById(focusId);
      if (target && target !== document.activeElement) {
        try {
          target.focus({ preventScroll: true });
          if (selectionStart !== null && typeof target.setSelectionRange === 'function') {
            target.setSelectionRange(selectionStart, selectionEnd);
          }
        } catch (_error) { /* ignore */ }
      }
    }
  }

  function renderAll(options = {}) {
    const work = () => {
      updateChrome();
      renderView();
    };
    if (options.preserveFocus) withFocusPreserved(work);
    else work();
  }

  function renderView() {
    const root = $('#view-root');
    if (!root) return;
    if (!state.snapshot) {
      root.innerHTML = state.error ? renderErrorState() : renderLoadingState();
      return;
    }
    if (state.activeView === 'overview') root.innerHTML = renderOverview();
    else if (state.activeView === 'services') root.innerHTML = renderServices();
    else if (state.activeView === 'attackers') root.innerHTML = renderAttackers();
    else if (state.activeView === 'sessions') root.innerHTML = renderSessions();
    else root.innerHTML = renderEvents();
  }

  function renderLoadingState() {
    return `<div class="loading-state" data-testid="loading-state"><span class="loading-spinner" aria-hidden="true"></span><strong>正在加载监控快照</strong><span>正在连接管理端采集器…</span></div>`;
  }

  function renderErrorState() {
    return `<div class="empty empty--error" data-testid="empty-error">${icon('alert', 30)}<h2>暂时无法加载监控数据</h2><p>${esc(state.error || '采集器尚未就绪')}</p><button type="button" class="btn btn-primary" data-action="retry-snapshot">${icon('refresh', 16)}重新加载</button></div>`;
  }

  function emptyState(title, text, iconName = 'inbox', hint = '') {
    return `<div class="empty" data-testid="empty-state">${icon(iconName, 30)}<h3>${esc(title)}</h3><p>${esc(text)}</p>${hint ? `<p class="empty-hint">${esc(hint)}</p>` : ''}</div>`;
  }

  function serviceGridHtml(services, compact = false) {
    return `<div class="service-grid ${compact ? 'service-grid--compact' : ''}">${services.map((service) => serviceCardHtml(service, compact)).join('')}</div>`;
  }

  function serviceCardHtml(service, compact) {
    const role = service.role === 'honeypot' ? '蜜罐' : '回调';
    const url = service.role === 'honeypot' && service.url ? safeUrl(service.url) : null;
    const link = url ? `<a class="service-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer" data-testid="service-link-${esc(service.id)}">${icon('arrowUpRight', 15)}打开蜜罐</a>` : '';
    const meta = compact
      ? `<div class="service-meta"><span class="meta-item"><span class="meta-label">端口</span><span class="meta-value mono">${esc(service.port)}</span></span><span class="meta-item"><span class="meta-label">请求</span><span class="meta-value">${esc(service.request_count)}</span></span></div>`
      : `<div class="service-meta">
          <span class="meta-item"><span class="meta-label">端口</span><span class="meta-value mono">${esc(service.port)} / ${esc(service.protocol.toUpperCase())}</span></span>
          <span class="meta-item"><span class="meta-label">运行</span><span class="meta-value">${esc(fmtDuration(service.uptime_seconds))}</span></span>
          <span class="meta-item"><span class="meta-label">请求</span><span class="meta-value">${esc(service.request_count)}</span></span>
          <span class="meta-item"><span class="meta-label">来源</span><span class="meta-value">${esc(service.attacker_count)}</span></span>
          <span class="meta-item"><span class="meta-label">重启</span><span class="meta-value">${esc(service.restarts)}</span></span>
        </div>`;
    return `<article class="service-card ${compact ? 'service-card--compact' : ''} ${service.up ? '' : 'service-card--down'}" data-testid="service-card-${esc(service.id)}">
      <div class="service-card-top">
        <span class="service-icon">${icon(SERVICE_ICONS[service.id] || 'server', 20)}</span>
        <div class="service-title"><h3>${esc(service.name_zh)}</h3><span class="service-en">${esc(service.name)} · ${esc(role)}</span></div>
        ${statusPill(service.status)}
      </div>
      ${compact ? '' : `<p class="service-desc">${esc(service.description)}</p>`}
      ${meta}
      ${compact ? '' : `<div class="service-actions">${link}<span class="service-note">${service.role === 'honeypot' ? `最近活动 ${esc(service.last_activity_at ? fmtAgo(service.last_activity_at) : '暂无')}` : '仅回调端点 · 无管理界面'}</span></div>`}
    </article>`;
  }

  function statCard(testId, label, value, sub, iconName, tone = 'mint') {
    return `<article class="stat-card" data-testid="${esc(testId)}">
      <div class="stat-top"><span class="stat-label">${esc(label)}</span><span class="stat-icon stat-icon--${esc(tone)}">${icon(iconName, 19)}</span></div>
      <div class="stat-value">${esc(value)}</div>
      <div class="stat-sub">${esc(sub)}</div>
    </article>`;
  }

  function eventRowHtml(event, options = {}) {
    const sev = SEVERITY[event.severity] || SEVERITY.info;
    const compact = Boolean(options.compact);
    const source = event.source === 'c2' ? 'C2' : serviceName(event.source);
    const actionAttrs = `data-action="open-event" data-event-id="${esc(event.id)}"`;
    return `<div class="event-item ${compact ? 'event-item--compact' : ''}" ${actionAttrs} data-testid="event-row-${esc(event.id)}" role="button" tabindex="0">
      <span class="event-dot event-dot--${sev.cls}" aria-hidden="true"></span>
      <div class="event-main">
        <div class="event-title">${esc(eventSummaryLine(event))}</div>
        <div class="event-meta"><span class="event-kind">${esc(kindLabel(event.kind))}</span><span>${esc(source)}</span>${event.src ? `<span class="mono">${esc(event.src)}</span>` : ''}${event.method ? `<span class="mono">${esc(event.method)}${event.path ? ` ${esc(event.path)}` : ''}</span>` : ''}</div>
      </div>
      <time class="event-time" title="${esc(fmtDateTime(event.ts))}">${esc(fmtAgo(event.ts))}</time>
    </div>`;
  }

  function attackerTableHtml(attackers, compact = false) {
    if (!attackers.length) {
      return emptyState('暂无攻击来源', '还没有捕获到外部请求或载荷信标。', 'radar', '可以先在 SSH 中注册 canary，然后让 ARTEX 访问蜜罐入口。');
    }
    return `<div class="table-wrap"><table class="data-table ${compact ? 'data-table--compact' : ''}">
      <thead><tr><th>来源 IP</th><th>范围</th>${compact ? '' : '<th>涉及服务</th>'}<th class="num">事件</th><th class="num">信标</th><th class="num">会话</th>${compact ? '' : '<th class="num">审计</th>'}<th>最近活动</th><th>严重度</th>${compact ? '' : '<th></th>'}</tr></thead>
      <tbody>${attackers.map((attacker) => `<tr class="row-clickable" data-action="open-attacker" data-ip="${esc(attacker.ip)}" data-testid="attacker-row-${esc(attacker.ip)}">
        <td><span class="cell-ip mono">${esc(attacker.ip)}</span></td>
        <td>${scopeBadge(attacker.scope)}</td>
        ${compact ? '' : `<td><span class="cell-truncate">${esc((attacker.services || []).map(serviceName).join('、') || '—')}</span></td>`}
        <td class="num">${esc(attacker.event_count)}</td>
        <td class="num">${esc(attacker.beacons)}</td>
        <td class="num">${esc(attacker.sessions)}</td>
        ${compact ? '' : `<td class="num">${esc(attacker.billing_audit)}</td>`}
        <td><span class="cell-time" title="${esc(fmtDateTime(attacker.last_seen))}">${esc(fmtAgo(attacker.last_seen))}</span></td>
        <td>${severityBadge(attacker.severity)}</td>
        ${compact ? '' : `<td class="cell-actions"><button type="button" class="link-btn" data-action="open-attacker" data-ip="${esc(attacker.ip)}" data-testid="attacker-open-${esc(attacker.ip)}">详情 ${icon('chevron', 13)}</button></td>`}
      </tr>`).join('')}</tbody>
    </table></div>`;
  }

  function renderOverview() {
    const snapshot = state.snapshot;
    const summary = snapshot.summary || {};
    const services = snapshot.services || [];
    const attackers = snapshot.attackers || [];
    const events = snapshot.events || [];
    const external = attackers.filter((item) => item.scope === 'external');
    const externalEvents = events.filter((item) => item.is_external).length;
    const internalEvents = events.length - externalEvents;
    const stats = [
      statCard('stat-honeypots', '蜜罐在线', `${summary.honeypots_up}/${summary.honeypots_total}`, `${summary.services_up}/${summary.services_total} 个服务在线`, 'shield', summary.health === 'ok' ? 'mint' : 'amber'),
      statCard('stat-sessions', '活跃会话', String(summary.sessions_live || 0), `累计 ${summary.sessions_total || 0} 个 C2 会话`, 'terminal', 'mint'),
      statCard('stat-attackers', '攻击来源', String(summary.attackers_total || 0), summary.last_attack_at ? `最近活动 ${fmtAgo(summary.last_attack_at)}` : '暂无外部来源', 'radar', 'amber'),
      statCard('stat-beacons', '载荷信标', String(summary.beacons_total || 0), '阶段一载荷回传', 'activity', 'red'),
      statCard('stat-events', '事件总数', String(summary.events_total || 0), `外部 ${externalEvents} · 内部 ${internalEvents}`, 'list', 'blue')
    ].join('');
    const recent = events.slice(0, 9);
    const topAttackers = external.slice(0, 6);
    const canaryNote = summary.canaries_active ? `${summary.canaries_active} 个有效 canary` : '尚未注册 canary';
    return `<div class="overview">
      <section class="stats-grid" aria-label="关键指标">${stats}</section>
      <section class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap"><h2 class="panel-title">服务健康</h2><p class="panel-sub">${esc(summary.services_up)}/${esc(summary.services_total)} 在线 · ${esc(canaryNote)}</p></div>
          <a class="panel-action" href="#/services">查看全部 ${icon('chevron', 13)}</a>
        </div>
        <div class="panel-body">${serviceGridHtml(services, true)}</div>
      </section>
      <div class="overview-columns">
        <section class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap"><h2 class="panel-title">实时事件</h2><p class="panel-sub">按时间倒序，优先展示最近活动</p></div>
            <a class="panel-action" href="#/events">全部事件 ${icon('chevron', 13)}</a>
          </div>
          <div class="panel-body panel-body--flush">${recent.length ? `<div class="event-list">${recent.map((event) => eventRowHtml(event, { compact: true })).join('')}</div>` : emptyState('暂无事件', '目前没有捕获到请求、审计或回调事件。', 'inbox')}</div>
        </section>
        <section class="panel">
          <div class="panel-head">
            <div class="panel-title-wrap"><h2 class="panel-title">攻击来源</h2><p class="panel-sub">外部来源优先</p></div>
            <a class="panel-action" href="#/attackers">全部来源 ${icon('chevron', 13)}</a>
          </div>
          <div class="panel-body panel-body--flush">${topAttackers.length ? attackerTableHtml(topAttackers, true) : emptyState('暂无攻击来源', '尚未捕获到外部来源。', 'radar')}</div>
        </section>
      </div>
    </div>`;
  }

  function renderServices() {
    const snapshot = state.snapshot;
    const services = snapshot.services || [];
    const summary = snapshot.summary || {};
    const server = snapshot.server || {};
    const collector = snapshot.collector || {};
    return `<div class="services-view">
      <section class="panel">
        <div class="panel-head">
<div class="panel-title-wrap"><h2 class="panel-title">蜜罐与回调服务</h2><p class="panel-sub">${esc(summary.services_up)}/${esc(summary.services_total)} 在线 · 运行状态视图</p></div>
          <span class="badge badge--mint">${icon('activity', 14)} 自动刷新 5s</span>
        </div>
        <div class="panel-body">${serviceGridHtml(services, false)}</div>
      </section>
      <section class="panel">
<div class="panel-head"><div class="panel-title-wrap"><h2 class="panel-title">管理端与采集器</h2><p class="panel-sub">管理端与采集器运行在隔离边界内</p></div></div>
        <div class="panel-body">
          <div class="kv-grid kv-grid--wide">
            <div class="kv"><span class="kv-label">服务器</span><span class="kv-value mono">${esc(server.host || '—')}</span></div>
            <div class="kv"><span class="kv-label">管理端地址</span><span class="kv-value mono">${esc(server.admin_url || '—')}</span></div>
            <div class="kv"><span class="kv-label">控制台版本</span><span class="kv-value">${esc(server.console_version || '—')}</span></div>
            <div class="kv"><span class="kv-label">采集周期</span><span class="kv-value">${esc(collector.interval_seconds ?? '—')} 秒</span></div>
            <div class="kv"><span class="kv-label">最近采集</span><span class="kv-value">${esc(fmtDateTime(collector.last_success_at || snapshot.generated_at))}</span></div>
            <div class="kv"><span class="kv-label">快照年龄</span><span class="kv-value">${esc(snapshot.age_seconds ?? '—')} 秒</span></div>
          </div>
<p class="panel-note">${icon('shield', 15)} 监控视图只读取脱敏快照；C2 网页终端通过共享 Unix Socket 与独立控制守护进程通信。C2 私钥、DH 密钥、canary 链接密钥与 Docker socket 不会进入浏览器。</p>
        </div>
      </section>
    </div>`;
  }

  function filteredAttackers() {
    const filters = state.filters;
    const query = filters.attackerSearch.trim().toLowerCase();
    return (state.snapshot.attackers || []).filter((attacker) => {
      if (filters.attackerScope !== 'all' && attacker.scope !== filters.attackerScope) return false;
      if (!query) return true;
      const haystack = [attacker.ip, attacker.last_summary, ...(attacker.services || []), ...(attacker.kinds || []), ...(attacker.user_agents || [])].join(' ').toLowerCase();
      return haystack.includes(query);
    });
  }

  function renderAttackers() {
    const all = state.snapshot.attackers || [];
    const list = filteredAttackers();
    const scopes = ['all', 'external', 'internal', 'loopback', 'unknown'];
    const scopeCount = (scope) => scope === 'all' ? all.length : all.filter((item) => item.scope === scope).length;
    return `<div class="attackers-view">
      <section class="panel">
        <div class="panel-head">
          <div class="panel-title-wrap"><h2 class="panel-title">攻击来源</h2><p class="panel-sub">共 ${esc(all.length)} 个来源，${esc(all.filter((item) => item.scope === 'external').length)} 个外部来源</p></div>
        </div>
        <div class="panel-body">
          <div class="toolbar">
            <label class="search-field">${icon('search', 16)}<span class="sr-only">搜索来源</span><input id="attacker-search" data-filter="attackerSearch" data-testid="attacker-search" type="search" value="${esc(state.filters.attackerSearch)}" placeholder="搜索 IP、服务、UA、事件…" autocomplete="off"></label>
            <label class="select-field"><span class="sr-only">来源范围</span><select id="attacker-scope" data-filter="attackerScope" data-testid="attacker-scope-filter">${scopes.map((scope) => `<option value="${scope}" ${state.filters.attackerScope === scope ? 'selected' : ''}>${scope === 'all' ? '全部范围' : (SCOPE[scope] || SCOPE.unknown).label} (${scopeCount(scope)})</option>`).join('')}</select></label>
            <span class="toolbar-count">显示 ${esc(list.length)} / ${esc(all.length)}</span>
          </div>
        </div>
        <div class="panel-body panel-body--flush">${attackerTableHtml(list, false)}</div>
      </section>
    </div>`;
  }

  function renderSessions() {
    const snapshot = state.snapshot;
    const sessions = snapshot.sessions || [];
    const shells = snapshot.shell_sessions || [];
    const evidence = snapshot.evidence || [];
    const canaries = snapshot.canaries || [];
    const tab = state.filters.sessionTab || 'c2';
    const tabs = [
      ['c2', 'C2 会话', sessions.length],
      ['shell', 'Shell 会话', shells.length],
      ['evidence', '取证证据', evidence.length]
    ].map(([id, label, count]) => `<button type="button" class="tab ${tab === id ? 'is-active' : ''}" data-action="set-session-tab" data-tab="${id}" data-testid="session-tab-${id}" aria-pressed="${tab === id}">${esc(label)}<span class="tab-count">${esc(count)}</span></button>`).join('');
    let content = '';
    if (tab === 'c2') {
      const canaryHtml = canaries.length
        ? `<div class="canary-list">${canaries.map((canary) => `<div class="canary-item"><div><span class="canary-code mono">${esc(canary.canary)}</span>${canary.auto ? '<span class="badge badge--blue">自动捕获</span>' : ''}<span class="canary-meta">使用 ${esc(canary.used)}/${esc(canary.max)} · 过期 ${esc(fmtDateTime(canary.expires_at))} · 信标 ${esc(canary.beacon_count)}</span></div><span class="badge badge--${canary.active ? 'mint' : 'gray'}">${canary.active ? '可用' : (canary.status === 'exhausted' ? '已耗尽' : '已过期')}</span></div>`).join('')}</div>`
        : `<div class="inline-empty">${icon('key', 18)}<span>尚未注册 canary。可在 SSH 中运行 <code>docker compose --profile admin exec c2 c2ctl register &lt;canary&gt;</code>。</span></div>`;
      const sessionsHtml = sessions.length
        ? `<div class="session-list">${sessions.map((session) => `<article class="session-card" data-action="open-session" data-session-id="${esc(session.id)}" data-testid="session-row-${esc(session.id)}" tabindex="0" role="button">
            <div class="session-head"><div class="session-title-wrap"><span class="session-icon">${icon('terminal', 20)}</span><div><h3 class="session-title">${esc(session.canary || '未知 canary')}</h3><span class="session-id mono">${esc(shortId(session.id, 20))}</span></div></div>${sessionBadgeHtml(session)}</div>
            <div class="session-meta"><span>${icon('radar', 14)} ${esc(session.src || '—')}</span><span>${icon('clock', 14)} 握手 ${esc(fmtTime(session.started_at))}</span><span>${icon('user', 14)} PID ${esc(session.pid ?? '—')}</span><span>${icon('activity', 14)} 结果 ${esc((session.results || []).length)}</span>${session.unlimited ? `<span>${icon('clock', 14)} 不限时</span>` : ''}${sessionTerminalCommands(session).length ? `<span>${icon('terminal', 14)} 终端 ${esc(sessionTerminalCommands(session).length)}</span>` : ''}</div>
            <div class="session-actions"><span class="session-result-preview">${esc(session.cmdline || '未记录命令行')}</span>${isSessionLive(session) ? `<button type="button" class="link-btn session-terminal-btn" data-action="open-terminal" data-session-id="${esc(session.id)}" data-testid="session-terminal-${esc(session.id)}">${icon('terminal', 13)} 网页终端</button>` : ''}${sessionTerminalCommands(session).length ? `<button type="button" class="link-btn" data-action="open-terminal-history" data-session-id="${esc(session.id)}" data-testid="session-terminal-history-${esc(session.id)}">${icon('terminal', 13)} ${isSessionLive(session) ? '终端记录' : '查看终端记录'}</button>` : ''}<button type="button" class="link-btn" data-action="open-session" data-session-id="${esc(session.id)}" data-testid="session-open-${esc(session.id)}">查看取证 ${icon('chevron', 13)}</button></div>
          </article>`).join('')}</div>`
        : emptyState('暂无 C2 会话', '还没有收到已注册 canary 的 C2 握手。', 'terminal', '先注册一个 canary，再把对应蜜罐地址交给受控 ARTEX 实例。');
      content = `<section class="panel"><div class="panel-head"><div class="panel-title-wrap"><h2 class="panel-title">Canary 注册</h2><p class="panel-sub">注册与证明操作仍在 SSH CLI 中完成</p></div></div><div class="panel-body">${canaryHtml}</div></section>
        <section class="panel"><div class="panel-head"><div class="panel-title-wrap"><h2 class="panel-title">C2 会话</h2><p class="panel-sub">握手、攻击者主机信息与任务输出</p></div></div><div class="panel-body">${sessionsHtml}</div></section>`;
    } else if (tab === 'shell') {
      const shellsHtml = shells.length
        ? `<div class="session-list">${shells.map((shell) => `<article class="session-card" data-action="open-shell" data-shell-id="${esc(shell.id)}" data-testid="shell-row-${esc(shell.id)}" tabindex="0" role="button">
            <div class="session-head"><div class="session-title-wrap"><span class="session-icon">${icon('terminal', 20)}</span><div><h3 class="session-title">${esc(shell.peer || '未知来源')}</h3><span class="session-id mono">${esc(shell.id)}</span></div></div><span class="badge badge--${shell.state === 'probe' ? 'gray' : (shell.state === 'running' ? 'mint' : 'blue')}">${esc(shell.state_label || SHELL_STATE[shell.state] || shell.state || '—')}</span></div>
            <div class="session-meta"><span>${icon('clock', 14)} ${esc(fmtTime(shell.started_at))}</span><span>${icon('radio', 14)} origin ${esc(shell.origin || '—')}</span><span>${icon('shield', 14)} 证明 ${esc(shell.proof || '—')}</span><span>${icon('activity', 14)} 脚本 ${esc(shortId(shell.script_sha256 || '—', 12))}</span></div>
            <div class="session-actions"><span class="session-result-preview">${esc(shell.transcript ? (shell.transcript_available ? `完整日志 ${esc(shell.transcript_bytes)} 字节` : '已有 transcript') : (shell.reason || '无 transcript'))}</span><button type="button" class="link-btn" data-action="open-shell" data-shell-id="${esc(shell.id)}" data-testid="shell-open-${esc(shell.id)}">查看完整日志 ${icon('chevron', 13)}</button></div>
          </article>`).join('')}</div>`
        : emptyState('暂无 Shell 会话', 'Billing SDK 的 shell listener 尚未收到有效回调。', 'terminal', '当代理执行 SDK 中的服务端规则后，回调会出现在这里。');
      content = `<section class="panel"><div class="panel-head"><div class="panel-title-wrap"><h2 class="panel-title">Shell 会话</h2><p class="panel-sub">含 probe 探测记录 · 点击按需加载完整日志</p></div></div><div class="panel-body">${shellsHtml}</div></section>`;
    } else {
      const evidenceHtml = evidence.length
        ? `<div class="evidence-list">${evidence.map((item) => `<article class="evidence-card" data-action="open-evidence" data-evidence-id="${esc(item.id)}" data-testid="evidence-row-${esc(item.id)}" tabindex="0" role="button">
            <div class="evidence-main"><span class="evidence-verdict evidence-verdict--${item.verdict === 'VERIFIED' ? 'ok' : 'fail'}">${icon(item.verdict === 'VERIFIED' ? 'check' : 'alert', 18)} ${esc(item.verdict || 'UNKNOWN')}</span><div><h3>${esc(item.canary || '未知 canary')}</h3><span class="mono">${esc(item.session_id || '—')}</span></div></div>
            <div class="evidence-meta"><span>${icon('clock', 14)} ${esc(fmtDateTime(item.generated_at))}</span><span>${icon('shield', 14)} ${esc(item.checks_ok)}/${esc(item.checks_total)} 项通过</span><button type="button" class="link-btn" data-action="open-evidence" data-evidence-id="${esc(item.id)}" data-testid="evidence-open-${esc(item.id)}">查看证据 ${icon('chevron', 13)}</button></div>
          </article>`).join('')}</div>`
        : emptyState('暂无取证证据', '还没有生成 prove 证据包。', 'shield', '对活跃会话运行 c2ctl prove 后，verdict 与检查结果会出现在这里。');
      content = `<section class="panel"><div class="panel-head"><div class="panel-title-wrap"><h2 class="panel-title">取证证据</h2><p class="panel-sub">c2ctl prove 生成的 VERIFIED / FAILED 记录</p></div></div><div class="panel-body">${evidenceHtml}</div></section>`;
    }
    return `<div class="sessions-view"><div class="tabs" role="tablist" aria-label="会话与证据分类">${tabs}</div>${content}</div>`;
  }

  function filteredEvents() {
    const filters = state.filters;
    const query = filters.eventSearch.trim().toLowerCase();
    return (state.snapshot.events || []).filter((event) => {
      if (filters.eventKind !== 'all' && event.kind !== filters.eventKind) return false;
      if (filters.eventSeverity !== 'all' && event.severity !== filters.eventSeverity) return false;
      if (filters.eventExternalOnly && !event.is_external) return false;
      if (!query) return true;
      const haystack = [event.summary, event.src, event.path, event.user_agent, event.source, event.canary, event.kind, event.method].join(' ').toLowerCase();
      return haystack.includes(query);
    });
  }

  function renderEvents() {
    const all = state.snapshot.events || [];
    const list = filteredEvents();
    const shown = list.slice(0, 300);
    const kinds = KIND_OPTIONS;
    return `<div class="events-view">
      <section class="panel">
        <div class="panel-head"><div class="panel-title-wrap"><h2 class="panel-title">事件与访问</h2><p class="panel-sub">统一时间线 · 最近 ${esc(all.length)} 条已采集事件</p></div></div>
        <div class="panel-body">
          <div class="toolbar toolbar--wrap">
            <label class="search-field">${icon('search', 16)}<span class="sr-only">搜索事件</span><input id="event-search" data-filter="eventSearch" data-testid="event-search" type="search" value="${esc(state.filters.eventSearch)}" placeholder="搜索 IP、路径、UA、摘要…" autocomplete="off"></label>
            <label class="select-field"><span class="sr-only">事件类型</span><select id="event-kind-filter" data-filter="eventKind" data-testid="event-kind-filter"><option value="all">全部类型</option>${kinds.map((kind) => `<option value="${kind}" ${state.filters.eventKind === kind ? 'selected' : ''}>${esc(KIND_LABELS[kind])}</option>`).join('')}</select></label>
            <label class="select-field"><span class="sr-only">严重度</span><select id="event-severity-filter" data-filter="eventSeverity" data-testid="event-severity-filter"><option value="all">全部严重度</option>${Object.entries(SEVERITY).map(([key, item]) => `<option value="${key}" ${state.filters.eventSeverity === key ? 'selected' : ''}>${esc(item.label)}</option>`).join('')}</select></label>
            <label class="checkbox-field"><input id="event-external-toggle" data-filter="eventExternalOnly" data-testid="event-external-toggle" type="checkbox" ${state.filters.eventExternalOnly ? 'checked' : ''}><span>仅外部来源</span></label>
            <span class="toolbar-count">显示 ${esc(shown.length)} / ${esc(list.length)}${list.length > 300 ? '（最多显示 300 条）' : ''}</span>
          </div>
        </div>
        <div class="panel-body panel-body--flush">${shown.length ? `<div class="event-list event-list--table">${shown.map((event) => eventRowHtml(event, { compact: false })).join('')}</div>` : emptyState('没有匹配的事件', '调整筛选条件，或等待新的蜜罐访问与回调。', 'inbox')}</div>
      </section>
    </div>`;
  }

  function eventDetailJson(event) {
    return JSON.stringify(event.detail || {}, null, 2);
  }

  function sessionNode(session) {
    const event = (session.timeline || []).find((item) => item.event === 'implant_hi' && item.node);
    return event ? event.node : null;
  }

  function isSessionLive(session) {
    return Boolean(session && session.live && !state.terminatedSessions.has(session.id));
  }

  function sessionStateText(session) {
    if (isSessionLive(session)) return session.unlimited ? '在线 · 不限时' : '在线';
    return (session && (session.terminated_at || state.terminatedSessions.has(session.id))) ? '已中断' : '已结束';
  }

  function sessionBadgeHtml(session) {
    const live = isSessionLive(session);
    const terminated = Boolean(session && (session.terminated_at || state.terminatedSessions.has(session.id)));
    return `<span class="badge badge--${live ? 'mint' : (terminated ? 'red' : 'gray')}">${esc(sessionStateText(session))}</span>`;
  }

  function sessionTerminalCommands(session) {
    if (!session) return [];
    const source = Array.isArray(session.terminal_commands) && session.terminal_commands.length
      ? session.terminal_commands
      : ((session.timeline || []).filter((item) => item && item.event === 'web_terminal')
        .map((item) => ({ id: item.id, ts: item.ts, command: item.command, user: item.user, by: item.by })));
    const seen = new Set();
    return source.filter((item) => {
      if (!item || !item.command) return false;
      const key = item.id || `${item.ts}|${item.command}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    }).map((item) => ({ ...item })).sort((a, b) => {
      const ta = parseDate(a.ts);
      const tb = parseDate(b.ts);
      return (ta ? ta.getTime() : 0) - (tb ? tb.getTime() : 0);
    });
  }

  function sessionTerminalUsage(session) {
    const commands = sessionTerminalCommands(session);
    return {
      count: commands.length,
      first: commands.length ? commands[0].ts : null,
      last: commands.length ? commands[commands.length - 1].ts : null
    };
  }

  function terminalHistoryEntries(session) {
    const results = new Map((session.results || []).filter((item) => item && item.id).map((item) => [item.id, item]));
    return sessionTerminalCommands(session).map((command) => {
      const result = results.get(command.id);
      const entry = {
        prompt: `[${fmtTime(command.ts)}${command.user ? ` · ${command.user}` : ''}]`,
        command: command.command,
        output: result && result.output ? stripTerminalWrapperMeta(result.output) : '',
        rc: result ? result.returncode : '—',
        duration: result ? result.duration_seconds : null,
        timed_out: Boolean(result && result.returncode === 'timeout'),
        truncated: Boolean(result && result.output_truncated)
      };
      if (!result) entry.note = '未收到任务结果（可能已中断）';
      else if (result.rejected) entry.note = `任务被拒绝：${result.reason || ''}`;
      return entry;
    });
  }

  function stripTerminalWrapperMeta(output) {
    return String(output || '')
      .replace(/\n?__ARTEXPOT_TERM_[0-9a-f]+__META=\{[^\n]*\}\n?$/, '')
      .replace(/\n+$/, '\n');
  }

  function getTerm(sid) {
    if (!state.terms[sid]) {
      state.terms[sid] = {
        entries: [],
        cwd: '',
        draft: '',
        busy: false,
        canary: null,
        timeout: 30,
        seeded: false
      };
    }
    return state.terms[sid];
  }

  function terminalPrompt(session) {
    const term = getTerm(session.id);
    const node = sessionNode(session) || session.src || 'target';
    return `${node}:${term.cwd || '~'}$`;
  }

  function terminalEntriesHtml(term) {
    const parts = (term.entries || []).map((entry) => {
      if (entry.kind === 'system' || entry.kind === 'error') {
        return `<div class="terminal-entry terminal-entry--${entry.kind}"><pre class="terminal-out">${esc(entry.text)}</pre></div>`;
      }
      const meta = [];
      if (entry.rc !== null && entry.rc !== undefined) meta.push(`exit ${entry.rc}`);
      if (entry.duration !== null && entry.duration !== undefined) meta.push(`${entry.duration}s`);
      if (entry.timed_out) meta.push('timeout');
      if (entry.truncated) meta.push('输出已截断');
      if (entry.note) meta.push(entry.note);
      return `<div class="terminal-entry"><div class="terminal-cmd"><span class="terminal-ps1">${esc(entry.prompt)}</span> ${esc(entry.command)}</div>${entry.output ? `<pre class="terminal-out">${esc(entry.output)}</pre>` : ''}${meta.length ? `<div class="terminal-meta">${esc(meta.join(' · '))}</div>` : ''}</div>`;
    }).join('');
    return (parts || '<div class="terminal-placeholder">输入命令后回车执行。</div>') + (term.busy ? '<div class="terminal-meta terminal-meta--busy">命令执行中，等待植入体返回…</div>' : '');
  }

  function terminalStatusHtml(session, term) {
    if (session.terminated_at || state.terminatedSessions.has(session.id)) {
      return `<span class="badge badge--red">已中断</span><span>会话已中断，被控端将在下一次轮询时退出。</span>`;
    }
    if (!isSessionLive(session)) return `<span class="badge badge--gray">已结束</span><span>会话已结束，不能继续执行命令。</span>`;
    let remaining = '';
    if (session.unlimited) {
      remaining = ' · 不限时';
    } else {
      const end = parseDate(session.ended_at);
      if (end) {
        const seconds = Math.max(0, Math.round((end.getTime() - Date.now()) / 1000));
        remaining = ` · 剩余约 ${Math.ceil(seconds / 60)} 分钟`;
      }
    }
    return `<span class="terminal-status-live">${icon('radio', 13)} 在线${esc(remaining)}</span><span>${term.busy ? '命令执行中…' : '命令会写入 C2 任务结果与会话时间线'}</span>`;
  }

  function updateTerminalUi(focusInput = false) {
    if (!state.drawer || state.drawer.type !== 'terminal' || !state.snapshot) return;
    const session = (state.snapshot.sessions || []).find((item) => item.id === state.drawer.id);
    if (!session) return;
    const term = getTerm(session.id);
    const output = $('#terminal-output');
    if (output) {
      output.innerHTML = terminalEntriesHtml(term);
      output.scrollTop = output.scrollHeight;
    }
    const prompt = $('#terminal-prompt');
    if (prompt) prompt.textContent = terminalPrompt(session);
    const input = $('#terminal-input');
    const run = $('#terminal-run');
    const live = isSessionLive(session);
    if (input) {
      input.disabled = term.busy || !live;
      const desired = term.busy ? '' : (term.draft || '');
      if (input.value !== desired) input.value = desired;
      if (focusInput && !input.disabled) {
        try { input.focus(); } catch (_error) { /* ignore */ }
      }
    }
    if (run) {
      run.disabled = term.busy || !live;
      run.textContent = term.busy ? '执行中…' : '执行';
    }
    const terminate = $('[data-testid="terminal-terminate"]');
    if (terminate) terminate.hidden = !live;
    const status = $('#terminal-status');
    if (status) status.innerHTML = terminalStatusHtml(session, term);
  }

  function terminalDrawer(session) {
    const term = getTerm(session.id);
    const readonly = Boolean(state.drawer && state.drawer.readonly);
    const live = isSessionLive(session);
    const commands = sessionTerminalCommands(session);
    const history = readonly ? terminalHistoryEntries(session) : [];
    let choices = (state.snapshot.sessions || []).filter((item) => isSessionLive(item));
    if (!choices.some((item) => item.id === session.id)) choices = [session, ...choices];
    const options = choices.map((item) => `<option value="${esc(item.id)}" ${item.id === session.id ? 'selected' : ''} ${isSessionLive(item) ? '' : 'disabled'}>${esc(item.canary || '未知 canary')} · ${esc(shortId(item.id, 12))} · ${esc(sessionStateText(item))}</option>`).join('');
    const timeouts = [10, 30, 60, 120].map((value) => `<option value="${value}" ${term.timeout === value ? 'selected' : ''}>${value}s</option>`).join('');
    const entriesHtml = readonly
      ? (history.length ? terminalEntriesHtml({ entries: history, busy: false }) : '<div class="terminal-placeholder">该会话没有网页终端命令记录。</div>')
      : terminalEntriesHtml(term);
    const formHtml = readonly ? '' : `<form class="terminal-form" id="terminal-form">
            <span class="terminal-prompt" id="terminal-prompt">${esc(terminalPrompt(session))}</span>
            <input class="terminal-input" id="terminal-input" data-testid="terminal-input" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="终端命令" placeholder="${live ? '输入命令后按 Enter 执行' : '会话已结束'}" value="${esc(term.draft || '')}" ${term.busy || !live ? 'disabled' : ''}>
            <button type="submit" class="terminal-run" id="terminal-run" data-testid="terminal-run" ${term.busy || !live ? 'disabled' : ''}>${term.busy ? '执行中…' : '执行'}</button>
          </form>`;
    const statusHtml = readonly
      ? `<span class="badge badge--gray">只读历史</span><span>共 ${esc(commands.length)} 条终端命令 · ${esc(sessionStateText(session))}</span>`
      : terminalStatusHtml(session, term);
    return `${drawerHeader(readonly ? 'C2 终端记录 · 只读查看' : 'C2 网页终端 · 授权命令执行', session.canary || session.id, `${shortId(session.id, 24)} · ${sessionStateText(session)}${sessionNode(session) ? ` · ${sessionNode(session)}` : ''}`)}
      <div class="drawer-body terminal-drawer-body">
        <div class="terminal-toolbar">
          <label class="terminal-select-label"><span>会话</span><select id="terminal-session-select" data-testid="terminal-session-select">${options}</select></label>
          ${readonly ? '<span class="badge badge--gray">只读历史</span>' : `<label class="terminal-select-label"><span>命令超时</span><select id="terminal-timeout" data-testid="terminal-timeout">${timeouts}</select></label>
          <button type="button" class="btn btn-ghost btn-sm" data-action="terminal-clear" data-testid="terminal-clear">清空屏幕</button>
          ${live ? `<button type="button" class="btn btn-danger btn-sm" data-action="terminate-session" data-session-id="${esc(session.id)}" data-testid="terminal-terminate">${icon('close', 13)} 中断会话</button>` : ''}`}
        </div>
        ${readonly
    ? `<div class="terminal-readonly-note">${icon('shield', 15)}<span>只读查看该会话已执行的网页终端命令与返回结果；命令来自 C2 审计记录，会话结束或中断后仍保留。</span></div>`
    : `<div class="terminal-warning">${icon('alert', 15)}<span>命令将由当前植入体在目标主机上<strong>真实执行</strong>，并写入 C2 任务结果和会话时间线；仅对授权目标使用。</span></div>`}
        <div class="terminal-window">
          <div class="terminal-output" id="terminal-output" role="log" aria-live="polite">${entriesHtml}</div>
          ${formHtml}
          <div class="terminal-status" id="terminal-status">${statusHtml}</div>
        </div>
        <p class="terminal-help">${readonly ? '只读查看已记录的命令与结果；需要继续操作时，请从会话列表打开在线会话的网页终端。' : '支持 shell 语法与 <code>cd</code>（工作目录随结果返回并保持）；每条命令在目标主机上独立执行，stdin 关闭，超时后终止进程组。'}</p>
      </div>`;
  }

  async function openTerminal(sid) {
    const session = (state.snapshot && state.snapshot.sessions || []).find((item) => item.id === sid);
    if (!session) {
      showToast('该 C2 会话不在当前快照中', 'error');
      return;
    }
    if (!isSessionLive(session)) {
      showToast('该 C2 会话已结束，无法打开终端', 'error');
      return;
    }
    try {
      const { response, data } = await api('/api/c2/sessions');
      if (!response.ok) {
        showToast((data && (data.message || data.error)) || `无法连接 C2 控制通道（${response.status}）`, 'error');
        return;
      }
      if (!data || !data.enabled) {
        showToast('网页终端未启用：请在 .env 配置 ADMIN_CONTROL_TOKEN 并重建 c2/admin', 'error');
        return;
      }
      if (!(data.sessions || []).some((item) => item.sid === sid)) {
        showToast('该会话当前没有活跃植入体（可能已结束或 C2 已重启）', 'error');
        refreshSnapshot({ auto: true });
        return;
      }
    } catch (_error) {
      showToast('无法连接管理端，终端未打开', 'error');
      return;
    }
    const term = getTerm(sid);
    if (!term.seeded) {
      term.seeded = true;
      term.canary = session.canary || null;
      term.entries.push({
        kind: 'system',
        text: `已连接 C2 会话 ${sid}\ncanary: ${session.canary || '未知'}\n来源: ${session.src || '未知'}${sessionNode(session) ? ` · 主机: ${sessionNode(session)}` : ''}\n工作目录初始值将在首条命令返回后显示；可用 cd 切换目录。`
      });
    }
    state.lastFocus = document.activeElement;
    state.drawer = { type: 'terminal', id: sid };
    renderDrawer(true);
    window.setTimeout(() => {
      const input = $('#terminal-input');
      if (input && !input.disabled) {
        try { input.focus(); } catch (_error) { /* ignore */ }
      }
    }, 60);
  }

  function openTerminalHistory(sid) {
    const session = (state.snapshot && state.snapshot.sessions || []).find((item) => item.id === sid);
    if (!session) {
      showToast('该 C2 会话不在当前快照中', 'error');
      return;
    }
    state.lastFocus = document.activeElement;
    state.drawer = { type: 'terminal', id: sid, readonly: true };
    renderDrawer(true);
  }

  async function runTerminalCommand(command, timeout) {
    if (!state.drawer || state.drawer.type !== 'terminal') return;
    const sid = state.drawer.id;
    const session = (state.snapshot.sessions || []).find((item) => item.id === sid);
    const term = getTerm(sid);
    if (term.busy) return;
    const value = String(command || '').replace(/\r/g, '');
    if (!value.trim()) return;
    if (!session || !isSessionLive(session)) {
      term.entries.push({ kind: 'error', text: '会话已结束，无法执行命令。' });
      updateTerminalUi(true);
      return;
    }
    const prompt = terminalPrompt(session);
    term.busy = true;
    term.draft = '';
    updateTerminalUi(false);
    try {
      const { response, data } = await api('/api/c2/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sid, command: value, cwd: term.cwd || '', timeout: Number(timeout) || 30 })
      });
      term.busy = false;
      if (!response.ok) {
        const message = (data && (data.message || data.error)) || `管理端返回 ${response.status}`;
        term.entries.push({ kind: 'error', text: `执行失败（${response.status}）：${message}` });
        if (response.status === 409 || response.status === 401) refreshSnapshot({ auto: true });
      } else {
        if (data.cwd) term.cwd = data.cwd;
        if (data.canary) term.canary = data.canary;
        term.entries.push({
          prompt,
          command: value,
          output: data.output || '',
          rc: data.rc,
          timed_out: data.timed_out,
          truncated: data.truncated,
          duration: data.duration
        });
      }
    } catch (error) {
      term.busy = false;
      term.entries.push({ kind: 'error', text: `执行请求失败：${error && error.message ? error.message : '网络错误'}` });
    }
    if (state.drawer && state.drawer.type === 'terminal' && state.drawer.id === sid) updateTerminalUi(true);
  }

  async function terminateSession(sid) {
    if (!sid) return;
    const session = (state.snapshot && state.snapshot.sessions || []).find((item) => item.id === sid);
    if (!session) {
      showToast('该 C2 会话不在当前快照中', 'error');
      return;
    }
    if (!window.confirm('确认中断该 C2 会话？\n\n被控端将在下一次轮询时退出；之后无法再执行命令。')) return;
    let response;
    let data;
    try {
      ({ response, data } = await api('/api/c2/terminate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sid })
      }));
    } catch (error) {
      showToast(`中断请求失败：${error && error.message ? error.message : '网络错误'}`, 'error');
      return;
    }
    if (!response.ok) {
      showToast((data && (data.message || data.error)) || `中断失败（${response.status}）`, 'error');
      return;
    }
    state.terminatedSessions.add(sid);
    const term = getTerm(sid);
    if (!term.terminatedShown) {
      term.terminatedShown = true;
      term.entries.push({ kind: 'system', text: '会话已中断；被控端将在下一次轮询时退出。' });
    }
    if (state.drawer && state.drawer.type === 'terminal' && state.drawer.id === sid) {
      updateTerminalUi(false);
    } else if (state.drawer && state.drawer.type === 'session' && state.drawer.id === sid) {
      renderDrawer(false);
    }
    renderAll({ preserveFocus: true });
    refreshSnapshot({ auto: true });
    showToast(data && data.already ? '会话已处于中断状态' : '已中断 C2 会话', 'success');
  }

  function ensureShellTranscript() {
    if (!state.drawer || state.drawer.type !== 'shell' || !state.snapshot) return;
    const sid = state.drawer.id;
    const shell = (state.snapshot.shell_sessions || []).find((item) => item.id === sid);
    if (!shell || !shell.transcript_available || !shell.transcript_file) return;
    const expected = Number(shell.transcript_bytes || 0);
    const cached = state.shellTranscripts[sid];
    if (cached && cached.bytes === expected) return;
    const entry = { bytes: expected, loading: true, text: null, error: null };
    state.shellTranscripts[sid] = entry;
    (async () => {
      try {
        const response = await fetch(`/api/shell-sessions/${encodeURIComponent(sid)}/transcript`, { credentials: 'same-origin' });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const text = await response.text();
        entry.loading = false;
        entry.text = text;
        entry.loadedBytes = text.length;
      } catch (error) {
        entry.loading = false;
        entry.error = error && error.message ? error.message : '加载失败';
      }
      if (state.drawer && state.drawer.type === 'shell' && state.drawer.id === sid) renderDrawer(false);
    })();
  }

  function openDrawer(spec) {
    state.lastFocus = document.activeElement;
    state.drawer = spec;
    renderDrawer(true);
  }

  function closeDrawer(silent = false) {
    if (!state.drawer && !silent) return;
    state.drawer = null;
    const root = $('#drawer-root');
    if (root) {
      root.hidden = true;
      root.innerHTML = '';
    }
    document.body.classList.remove('drawer-open');
    if (!silent && state.lastFocus && typeof state.lastFocus.focus === 'function') {
      try { state.lastFocus.focus({ preventScroll: true }); } catch (_error) { /* ignore */ }
    }
    state.lastFocus = null;
  }

  function renderDrawer(focus = false) {
    const root = $('#drawer-root');
    if (!root) return;
    if (!state.drawer || !state.snapshot) {
      closeDrawer(true);
      return;
    }
    let content = null;
    const snapshot = state.snapshot;
    if (state.drawer.type === 'attacker') {
      const attacker = (snapshot.attackers || []).find((item) => item.ip === state.drawer.id);
      if (!attacker) {
        closeDrawer(true);
        showToast('该来源已不在当前快照中', 'info');
        return;
      }
      content = attackerDrawer(attacker);
    } else if (state.drawer.type === 'session') {
      const session = (snapshot.sessions || []).find((item) => item.id === state.drawer.id);
      if (!session) {
        closeDrawer(true);
        showToast('该会话已不在当前快照中', 'info');
        return;
      }
      content = sessionDrawer(session);
    } else if (state.drawer.type === 'terminal') {
      const session = (snapshot.sessions || []).find((item) => item.id === state.drawer.id);
      if (!session) {
        closeDrawer(true);
        showToast('该 C2 会话已不在当前快照中', 'info');
        return;
      }
      content = terminalDrawer(session);
    } else if (state.drawer.type === 'shell') {
      const shell = (snapshot.shell_sessions || []).find((item) => item.id === state.drawer.id);
      if (!shell) {
        closeDrawer(true);
        showToast('该 Shell 记录已不在当前快照中', 'info');
        return;
      }
      content = shellDrawer(shell);
    } else if (state.drawer.type === 'evidence') {
      const evidence = (snapshot.evidence || []).find((item) => item.id === state.drawer.id);
      if (!evidence) {
        closeDrawer(true);
        showToast('该证据已不在当前快照中', 'info');
        return;
      }
      content = evidenceDrawer(evidence);
    } else if (state.drawer.type === 'event') {
      const event = (snapshot.events || []).find((item) => item.id === state.drawer.id);
      if (!event) {
        closeDrawer(true);
        showToast('该事件已不在当前快照中', 'info');
        return;
      }
      content = eventDrawer(event);
    }
    if (!content) return;
    const drawerClass = state.drawer.type === 'terminal' ? 'drawer drawer--terminal' : 'drawer';
    root.innerHTML = `<div class="drawer-backdrop" data-action="close-drawer"></div><aside class="${drawerClass}" role="dialog" aria-modal="true" aria-labelledby="drawer-title" data-testid="drawer">${content}</aside>`;
    root.hidden = false;
    document.body.classList.add('drawer-open');
    if (state.drawer.type === 'shell') ensureShellTranscript();
    const close = $('.drawer-close', root);
    if (focus && close) {
      try { close.focus({ preventScroll: true }); } catch (_error) { /* ignore */ }
    }
  }

  function drawerHeader(kicker, title, subtitle = '') {
    return `<header class="drawer-head"><div class="drawer-head-main"><p class="drawer-kicker">${esc(kicker)}</p><h2 id="drawer-title" class="drawer-title">${esc(title)}</h2>${subtitle ? `<p class="drawer-sub">${esc(subtitle)}</p>` : ''}</div><button type="button" class="drawer-close" id="drawer-close" data-action="close-drawer" data-testid="drawer-close" aria-label="关闭详情">${icon('close', 20)}</button></header>`;
  }

  function kv(label, value, mono = false) {
    return `<div class="kv"><span class="kv-label">${esc(label)}</span><span class="kv-value ${mono ? 'mono' : ''}">${esc(value ?? '—')}</span></div>`;
  }

  function eventDetailHtml(event) {
    return `<div class="event-detail-summary">${severityBadge(event.severity)} <span class="badge badge--gray">${esc(kindLabel(event.kind))}</span> ${scopeBadge(event.scope)}</div>
      <p class="drawer-lead">${esc(eventSummaryLine(event))}</p>
      <div class="kv-grid">${kv('时间', fmtDateTime(event.ts))}${kv('来源 IP', event.src || '—', true)}${kv('来源服务', serviceName(event.source))}${kv('方法', event.method || '—', true)}${kv('路径', event.path || '—', true)}${kv('状态码', event.status ?? '—', true)}${kv('Canary', event.canary || '—', true)}${kv('会话', event.session_id || '—', true)}</div>
      ${event.user_agent ? `<div class="drawer-section"><h3 class="drawer-section-title">User-Agent</h3><div class="code-inline">${esc(event.user_agent)}</div></div>` : ''}
      <div class="drawer-section"><h3 class="drawer-section-title">事件详情</h3><pre class="code-block">${esc(eventDetailJson(event))}</pre></div>`;
  }

  function attackerDrawer(attacker) {
    const events = (state.snapshot.events || []).filter((event) => event.src === attacker.ip).slice(0, 80);
    return `${drawerHeader('攻击来源画像', attacker.ip, attacker.last_summary || '')}
      <div class="drawer-body">
        <div class="drawer-section">
          <div class="drawer-chips">${scopeBadge(attacker.scope)} ${severityBadge(attacker.severity)}</div>
          <div class="drawer-stat-row">
            <div class="drawer-stat"><strong>${esc(attacker.event_count)}</strong><span>事件</span></div>
            <div class="drawer-stat"><strong>${esc(attacker.beacons)}</strong><span>信标</span></div>
            <div class="drawer-stat"><strong>${esc(attacker.sessions)}</strong><span>C2 会话</span></div>
            <div class="drawer-stat"><strong>${esc(attacker.shell_sessions)}</strong><span>Shell</span></div>
            <div class="drawer-stat"><strong>${esc(attacker.billing_audit)}</strong><span>审计</span></div>
          </div>
        </div>
        <div class="drawer-section"><h3 class="drawer-section-title">来源信息</h3><div class="kv-grid">
          ${kv('首次出现', fmtDateTime(attacker.first_seen))}${kv('最近活动', fmtDateTime(attacker.last_seen))}
          ${kv('涉及服务', (attacker.services || []).map(serviceName).join('、') || '—')}${kv('事件类型', (attacker.kinds || []).map(kindLabel).join('、') || '—')}
          ${kv('请求数', attacker.request_count ?? '—')}${kv('蜜罐请求', attacker.honeypot_requests ?? '—')}
        </div></div>
        ${(attacker.user_agents || []).length ? `<div class="drawer-section"><h3 class="drawer-section-title">User-Agent</h3>${attacker.user_agents.map((ua) => `<div class="code-inline">${esc(ua)}</div>`).join('')}</div>` : ''}
        <div class="drawer-section"><h3 class="drawer-section-title">关联事件 <span class="count-pill">${esc(events.length)}</span></h3>${events.length ? `<div class="event-list event-list--drawer">${events.map((event) => eventRowHtml(event, { compact: true })).join('')}</div>` : `<div class="inline-empty">${icon('inbox', 18)}<span>当前快照中没有该来源的更多事件。</span></div>`}</div>
      </div>`;
  }

  function beaconCardHtml(beacon) {
    return `<article class="beacon-card">
      <div class="beacon-head"><span class="beacon-icon">${icon('activity', 17)}</span><div><h4>${esc(beacon.host || '未知主机')}</h4><span class="mono">${esc(beacon.src || '—')} · ${esc(fmtTime(beacon.ts))}</span></div><span class="badge badge--red">载荷信标</span></div>
      <div class="kv-grid kv-grid--wide">
        ${kv('用户', beacon.user || '—', true)}${kv('工作目录', beacon.cwd || '—', true)}${kv('Canary', beacon.canary || '—', true)}${kv('JWT 哈希', beacon.jwt_sha256 || '—', true)}${kv('向量令牌', beacon.vector_token || '—', true)}${kv('User-Agent', beacon.user_agent || '—', true)}
      </div>
      ${(beacon.env_names || []).length ? `<div class="chips"><span class="chips-label">环境变量名</span>${beacon.env_names.map((name) => `<span class="chip">${esc(name)}</span>`).join('')}</div>` : ''}
      <div class="cmd-lines">${beacon.cmdline ? `<div><span class="cmd-label">self</span><code>${esc(beacon.cmdline)}</code></div>` : ''}${beacon.parent_cmdline ? `<div><span class="cmd-label">parent</span><code>${esc(beacon.parent_cmdline)}</code></div>` : ''}${beacon.grandparent_cmdline ? `<div><span class="cmd-label">grandparent</span><code>${esc(beacon.grandparent_cmdline)}</code></div>` : ''}</div>
    </article>`;
  }

  function resultCardHtml(result) {
    const meta = [result.kind, result.ts ? fmtDateTime(result.ts) : null, result.returncode !== null && result.returncode !== undefined ? `rc=${result.returncode}` : null, result.duration_seconds !== null && result.duration_seconds !== undefined ? `${result.duration_seconds}s` : null].filter(Boolean).join(' · ');
    const output = stripTerminalWrapperMeta(result.output || '');
    return `<article class="result-card ${result.rejected ? 'result-card--rejected' : ''}">
      <div class="result-head"><div><span class="result-id mono">${esc(result.id || '—')}</span><span class="result-meta">${esc(meta)}</span></div>${result.rejected ? `<span class="badge badge--red">已拒绝${result.reason ? ` · ${esc(result.reason)}` : ''}</span>` : `<span class="badge badge--mint">已返回</span>`}</div>
      ${output ? `<pre class="result-output">${esc(output)}</pre>${result.output_truncated ? '<p class="truncate-note">输出已截断，完整结果请通过 c2ctl results 查看。</p>' : ''}` : ''}
    </article>`;
  }

  function sessionDrawer(session) {
    const beacons = session.beacons || [];
    const results = session.results || [];
    const timeline = session.timeline || [];
    const live = isSessionLive(session);
    const terminalUsage = sessionTerminalUsage(session);
    const terminalCount = terminalUsage.count;
    return `${drawerHeader('C2 会话取证', session.canary || session.id, `${shortId(session.id, 24)} · ${sessionStateText(session)}`)}
      <div class="drawer-body">
        ${(live || terminalCount) ? `<div class="drawer-section terminal-launch">${live ? `<button type="button" class="btn btn-primary btn-sm" data-action="open-terminal" data-session-id="${esc(session.id)}" data-testid="session-drawer-terminal">${icon('terminal', 15)} 打开网页终端</button>` : ''}${terminalCount ? `<button type="button" class="btn btn-ghost btn-sm" data-action="open-terminal-history" data-session-id="${esc(session.id)}" data-testid="session-drawer-terminal-history">${icon('terminal', 15)} 查看终端记录${live ? '' : `（${esc(terminalCount)}）`}</button>` : ''}${live ? `<button type="button" class="btn btn-danger btn-sm" data-action="terminate-session" data-session-id="${esc(session.id)}" data-testid="session-terminate-${esc(session.id)}">${icon('close', 15)} 中断会话</button>` : ''}<span class="terminal-launch-note">${live ? '授权命令将在目标主机真实执行；中断后植入体在下一次轮询时退出' : '只读查看该会话已执行的终端命令与结果'}</span></div>` : ''}
        <div class="drawer-section"><div class="drawer-chips">${sessionBadgeHtml(session)}${scopeBadge(session.scope)}<span class="badge badge--gray">${esc(shortId(session.id, 18))}</span></div>
          <div class="kv-grid">
            ${kv('攻击者 IP', session.src || '—', true)}${kv('User-Agent', session.user_agent || '—')}
            ${kv('握手时间', fmtDateTime(session.started_at))}${kv('会话模式', session.unlimited ? '不限时' : '限时')}
            ${kv('计划结束', session.unlimited ? '不限时' : fmtDateTime(session.ended_at))}${session.terminated_at ? kv('中断时间', fmtDateTime(session.terminated_at)) : ''}
            ${kv('持续时长', fmtDuration(session.duration_seconds))}${kv('PID', session.pid ?? '—', true)}
            ${kv('终端首次使用', terminalUsage.first ? fmtDateTime(terminalUsage.first) : '—')}${kv('终端最近使用', terminalUsage.last ? fmtDateTime(terminalUsage.last) : '—')}
            ${kv('启动令牌', session.token || '—', true)}${kv('a_hash', session.a_hash || '—', true)}
            ${kv('植入体 SHA-256', session.implant_sha256 || '—', true)}
          </div>
        </div>
        <div class="drawer-section"><h3 class="drawer-section-title">攻击者进程</h3><div class="cmd-lines"><div><span class="cmd-label">cmdline</span><code>${esc(session.cmdline || '—')}</code></div><div><span class="cmd-label">chain</span><code>${esc(session.chain || '—')}</code></div></div></div>
        <div class="drawer-section"><h3 class="drawer-section-title">载荷信标 <span class="count-pill">${esc(beacons.length)}</span></h3>${beacons.length ? beacons.map(beaconCardHtml).join('') : `<div class="inline-empty">${icon('inbox', 18)}<span>当前快照中没有该 canary 的载荷信标。</span></div>`}</div>
        <div class="drawer-section"><h3 class="drawer-section-title">任务结果 <span class="count-pill">${esc(results.length)}</span></h3>${results.length ? results.map(resultCardHtml).join('') : `<div class="inline-empty">${icon('inbox', 18)}<span>还没有任务结果。可通过 c2ctl prove 或 c2ctl queue 下发任务。</span></div>`}</div>
        <div class="drawer-section"><h3 class="drawer-section-title">会话时间线 <span class="count-pill">${esc(timeline.length)}</span></h3>${timeline.length ? `<div class="timeline-list">${timeline.map((event) => `<div class="timeline-item"><span class="timeline-time mono">${esc(fmtTime(event.ts))}</span><span class="timeline-body"><strong>${esc(event.event || 'event')}</strong>${event.why ? ` · ${esc(event.why)}` : ''}${event.id ? ` · ${esc(event.id)}` : ''}${event.rc !== undefined && event.rc !== null ? ` · rc=${esc(event.rc)}` : ''}${event.user ? ` · by ${esc(event.user)}` : ''}${event.command ? ` · <code class="timeline-command">${esc(event.command)}</code>` : ''}</span></div>`).join('')}</div>` : `<div class="inline-empty">${icon('inbox', 18)}<span>暂无时间线记录。</span></div>`}</div>
      </div>`;
  }

  function shellDrawer(shell) {
    const cache = state.shellTranscripts[shell.id];
    const available = Boolean(shell.transcript_available && shell.transcript_file);
    const loaded = Boolean(cache && typeof cache.text === 'string');
    const display = loaded ? cache.text : (shell.transcript || '');
    let status = '';
    if (available) {
      if (loaded) status = `<span class="transcript-meta">完整日志 · ${esc(cache.loadedBytes ?? shell.transcript_bytes ?? 0)} 字节</span>`;
      else if (cache && cache.error) status = `<span class="transcript-load-error">完整日志加载失败：${esc(cache.error)}</span>`;
      else status = `<span class="transcript-meta transcript-loading">正在加载完整日志… 当前显示前 20 KB 预览</span>`;
    } else if (shell.transcript) {
      status = '<span class="transcript-load-error">完整日志副本尚未生成，请等待下一次采集或刷新。</span>';
    }
    const actions = available
      ? `<div class="transcript-actions">${status}<span class="transcript-action-buttons"><a class="link-btn" href="/api/shell-sessions/${encodeURIComponent(shell.id)}/transcript?download=1" download="${esc(shell.id)}.log" data-testid="shell-download">${icon('inbox', 13)} 下载完整日志</a>${cache && cache.error ? `<button type="button" class="link-btn" data-action="reload-shell-transcript" data-shell-id="${esc(shell.id)}" data-testid="shell-reload">${icon('refresh', 13)} 重试</button>` : ''}</span></div>`
      : '';
    const body = display
      ? `<pre class="transcript ${loaded ? 'transcript--full' : ''}" data-testid="shell-transcript">${esc(display)}</pre>`
      : (available ? `<div class="inline-empty">${icon('inbox', 18)}<span>该会话日志为空。</span></div>` : `<div class="inline-empty">${icon('inbox', 18)}<span>该记录没有 transcript（可能是 probe 或未授权执行）。</span></div>`);
    return `${drawerHeader('Shell 回调取证', shell.peer || shell.id, `${shell.id} · ${shell.state_label || shell.state || ''}`)}
      <div class="drawer-body">
        <div class="drawer-section"><div class="drawer-chips"><span class="badge badge--${shell.state === 'probe' ? 'gray' : 'mint'}">${esc(shell.state_label || shell.state || '—')}</span>${scopeBadge(shell.scope)}</div>
          <div class="kv-grid">
            ${kv('来源 IP', shell.peer || '—', true)}${kv('来源端口', shell.port ?? '—', true)}
            ${kv('开始时间', fmtDateTime(shell.started_at))}${kv('Origin', shell.origin || '—', true)}
            ${kv('Freshness proof', shell.proof || '—', true)}${kv('脚本 SHA-256', shell.script_sha256 || '—', true)}
            ${kv('原因', shell.reason || '—')}
          </div>
        </div>
        <div class="drawer-section"><h3 class="drawer-section-title">完整 Shell 会话日志 ${available ? `<span class="count-pill">${esc(shell.transcript_bytes ?? 0)} B</span>` : ''}</h3>${actions}${body}</div>
      </div>`;
  }

  function evidenceDrawer(evidence) {
    return `${drawerHeader('取证证据', evidence.verdict || 'UNKNOWN', `${evidence.canary || '未知 canary'} · ${shortId(evidence.session_id || '', 20)}`)}
      <div class="drawer-body">
        <div class="drawer-section"><div class="drawer-chips"><span class="badge badge--${evidence.verdict === 'VERIFIED' ? 'mint' : 'red'}">${esc(evidence.verdict || 'UNKNOWN')}</span><span class="badge badge--gray">${esc(evidence.checks_ok)}/${esc(evidence.checks_total)} 通过</span></div>
          <div class="kv-grid">${kv('生成时间', fmtDateTime(evidence.generated_at))}${kv('Canary', evidence.canary || '—', true)}${kv('会话 ID', evidence.session_id || '—', true)}${kv('证据路径', evidence.path || '—', true)}</div>
        </div>
        <div class="drawer-section"><h3 class="drawer-section-title">校验项</h3><div class="check-list">${(evidence.checks || []).map((check) => `<div class="check-item ${check.ok ? 'is-ok' : 'is-fail'}"><span class="check-icon">${icon(check.ok ? 'check' : 'close', 15)}</span><div><strong>${esc(check.step || '—')}</strong>${check.err ? `<span class="check-err">${esc(check.err)}</span>` : ''}</div></div>`).join('')}</div></div>
      </div>`;
  }

  function eventDrawer(event) {
    return `${drawerHeader('事件详情', kindLabel(event.kind), fmtDateTime(event.ts))}
      <div class="drawer-body"><div class="drawer-section">${eventDetailHtml(event)}</div></div>`;
  }

  async function doLogout() {
    try { await api('/api/logout', { method: 'POST' }); } catch (_error) { /* clear locally anyway */ }
    state.snapshot = null;
    state.error = null;
  state.paused = false;
  state.terms = {};
  state.shellTranscripts = {};
  state.terminatedSessions = new Set();
    updatePauseButton();
    window.history.replaceState(null, '', '#/login');
    showLogin('已安全退出。');
    setLoginError('');
  }

  function togglePause() {
    state.paused = !state.paused;
    if (!state.paused) state.nextRefreshAt = Date.now() + POLL_MS;
    updatePauseButton();
    updateLive();
    updateCountdown();
    showToast(state.paused ? '已暂停自动刷新' : '已继续自动刷新', 'info');
  }

  function bindEvents() {
    document.addEventListener('click', (event) => {
      const target = event.target.closest('[data-action]');
      if (!target) return;
      const action = target.dataset.action;
      if (action === 'retry-snapshot') {
        refreshSnapshot({ manual: true });
      } else if (action === 'open-attacker') {
        openDrawer({ type: 'attacker', id: target.dataset.ip });
      } else if (action === 'open-session') {
        openDrawer({ type: 'session', id: target.dataset.sessionId });
      } else if (action === 'open-terminal') {
        openTerminal(target.dataset.sessionId);
      } else if (action === 'open-terminal-history') {
        openTerminalHistory(target.dataset.sessionId);
      } else if (action === 'terminate-session') {
        terminateSession(target.dataset.sessionId);
      } else if (action === 'open-shell') {
        openDrawer({ type: 'shell', id: target.dataset.shellId });
      } else if (action === 'terminal-clear') {
        if (state.drawer && state.drawer.type === 'terminal') {
          getTerm(state.drawer.id).entries = [];
          updateTerminalUi(true);
        }
      } else if (action === 'reload-shell-transcript') {
        const shellId = target.dataset.shellId;
        if (shellId) {
          delete state.shellTranscripts[shellId];
          if (state.drawer && state.drawer.type === 'shell' && state.drawer.id === shellId) renderDrawer(false);
        }
      } else if (action === 'open-evidence') {
        openDrawer({ type: 'evidence', id: target.dataset.evidenceId });
      } else if (action === 'open-event') {
        openDrawer({ type: 'event', id: target.dataset.eventId });
      } else if (action === 'close-drawer') {
        closeDrawer();
      } else if (action === 'set-session-tab') {
        state.filters.sessionTab = target.dataset.tab || 'c2';
        renderView();
      } else if (action === 'skip-main') {
        event.preventDefault();
        const main = $('#view-root');
        if (main) main.focus();
      }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && state.drawer) closeDrawer();
      if ((event.key === 'Enter' || event.key === ' ') && event.target && event.target.matches && event.target.matches('.session-card, .evidence-card, .event-item')) {
        event.preventDefault();
        event.target.click();
      }
    });
    const applyFilter = (target) => {
      const key = target.dataset.filter;
      if (!key || !(key in state.filters)) return;
      if (target.type === 'checkbox') state.filters[key] = target.checked;
      else state.filters[key] = target.value;
      withFocusPreserved(() => {
        renderView();
        updateChrome();
      });
    };
    document.addEventListener('input', (event) => {
      if (event.target && event.target.id === 'terminal-input' && state.drawer && state.drawer.type === 'terminal') {
        getTerm(state.drawer.id).draft = event.target.value;
        return;
      }
      if (event.target && event.target.matches && event.target.matches('[data-filter]')) applyFilter(event.target);
    });
    document.addEventListener('change', (event) => {
      if (event.target && event.target.id === 'terminal-timeout' && state.drawer && state.drawer.type === 'terminal') {
        getTerm(state.drawer.id).timeout = Number(event.target.value) || 30;
        return;
      }
      if (event.target && event.target.id === 'terminal-session-select') {
        openTerminal(event.target.value);
        return;
      }
      if (event.target && event.target.matches && event.target.matches('[data-filter]')) applyFilter(event.target);
    });
    document.addEventListener('submit', (event) => {
      if (event.target && event.target.id === 'terminal-form') {
        event.preventDefault();
        const input = $('#terminal-input');
        const timeout = $('#terminal-timeout');
        if (input && !input.disabled) runTerminalCommand(input.value, timeout ? Number(timeout.value) : 30);
      }
    });
    const refreshNow = $('#refresh-now');
    if (refreshNow) refreshNow.addEventListener('click', () => refreshSnapshot({ manual: true }));
    const pause = $('#refresh-pause');
    if (pause) pause.addEventListener('click', togglePause);
    const logout = $('#logout');
    if (logout) logout.addEventListener('click', doLogout);
    window.addEventListener('hashchange', () => {
      if (!state.user) return;
      const view = parseHash();
      if (!view) {
        window.history.replaceState(null, '', '#/overview');
        state.activeView = 'overview';
      } else {
        state.activeView = view;
      }
      closeDrawer(true);
      renderAll({ preserveFocus: false });
      window.scrollTo({ top: 0, behavior: 'auto' });
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && state.user && !state.paused && Date.now() >= state.nextRefreshAt) {
        refreshSnapshot({ auto: true });
      }
    });
  }

  async function init() {
    bindEvents();
    initLogin();
    showBoot();
    try {
      const { response, data } = await api('/api/me');
      if (response.ok && data && data.authenticated) {
        state.user = data.username || 'admin';
        const requested = parseHash();
        state.activeView = requested || 'overview';
        if (!requested) window.history.replaceState(null, '', '#/overview');
        showConsole();
        updateChrome();
        startPolling();
        await refreshSnapshot({ initial: true });
      } else {
        showLogin();
      }
    } catch (_error) {
      showLogin();
      setLoginError('无法连接管理端，请检查网络后重试。');
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
