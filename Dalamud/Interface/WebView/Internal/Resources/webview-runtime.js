(() => {
  if (window.__dalamudRuntimeLoaded) return;
  window.__dalamudRuntimeLoaded = true;

  const postInternal = (obj) => {
    if (window.chrome && window.chrome.webview && window.chrome.webview.postMessage) {
      window.chrome.webview.postMessage(obj);
    }
  };

  let windowState = Object.freeze({
    isOpen: true,
    isHidden: false,
    isDormant: false,
    isVisible: true,
    isTopMost: false,
    isPinned: false,
    isClickthrough: false,
    opacity: 1,
    backgroundBlurFactor: null,
    showTitleBar: true,
    showBorder: true,
    allowResize: true,
    isFocused: false,
    isExternalViewport: false,
    isDevToolsOpen: false,
    isAudioMuted: false,
    width: 0,
    height: 0,
    minWidth: 0,
    minHeight: 0,
    maxWidth: 0,
    maxHeight: 0
  });

  const windowListeners = new Set();
  const channelValues = Object.create(null);
  const channelListeners = new Map();
  const streamMeta = Object.create(null);
  const streamBuffers = Object.create(null);
  const streamListeners = new Map();
  const streamPending = new Set();
  const streamInFlight = new Map();
  let streamRaf = 0;

  let themeState = Object.freeze({
    colorScheme: 'dark',
    windowBg: 'rgba(15, 17, 23, 0.94)',
    childBg: 'rgba(20, 23, 31, 0.72)',
    text: '#f3f4f8',
    textMuted: '#9aa4b8',
    border: 'rgba(255, 255, 255, 0.14)',
    accent: '#4a85e6',
    accentHover: '#5e96f2',
    accentActive: '#3a72cf',
    header: 'rgba(56, 98, 170, 0.45)',
    frameBg: 'rgba(34, 40, 54, 0.72)',
    windowRounding: 8,
    frameRounding: 4,
    scale: 1,
    fontSize: 13,
    blurScale: 1
  });
  const themeListeners = new Set();
  const eventListeners = new Map();
  const pendingInvokes = new Map();
  let nextReqId = 1;

  class DalamudCommandError extends Error {
    constructor(code, message, details) {
      super(message || 'Dalamud command failed');
      this.name = 'DalamudCommandError';
      this.code = code || 'COMMAND_ERROR';
      this.details = details;
    }
  }

  const notifyEventListeners = (name, payload) => {
    const set = eventListeners.get(name);
    if (set) {
      Array.from(set).forEach((fn) => {
        try { fn(payload, name); } catch (_) {}
      });
    }
  };

  const notifyWindowListeners = (nextState) => {
    windowState = Object.freeze(Object.assign({}, nextState));
    windowListeners.forEach((fn) => {
      try { fn(windowState); } catch (_) {}
    });
    try {
      window.dispatchEvent(new CustomEvent('dalamud:windowStateChanged', { detail: windowState }));
    } catch (_) {}
  };

  const notifyChannelListeners = (channel, value) => {
    if (value === undefined) {
      delete channelValues[channel];
    } else {
      channelValues[channel] = value;
    }
    const set = channelListeners.get(channel);
    if (set) {
      set.forEach((fn) => {
        try { fn(value, channel); } catch (_) {}
      });
    }
    try {
      window.dispatchEvent(new CustomEvent('dalamud:stateChanged', { detail: { channel, value } }));
    } catch (_) {}
  };

  const THEME_STYLE_ID = 'dalamud-global-theme';

  const applyThemeCss = (t) => {
    const root = document.documentElement;
    if (!root) return;

    const existing = document.getElementById(THEME_STYLE_ID);
    if (!t) {
      if (existing) existing.remove();
      delete root.dataset.dalamudTheme;
      return;
    }

    const safeCssVal = (val) => {
      if (val === undefined || val === null) return '';
      const s = String(val).trim();
      if (!s || /[{};\r\n<>]|\/\*|\*\/|url\(|expression\(/i.test(s)) return '';
      return s;
    };
    const pickNum = (val, fallback) => {
      const n = Number(val);
      return Number.isFinite(n) ? n : fallback;
    };

    const rawScheme = safeCssVal(t.colorScheme);
    const colorScheme = rawScheme === 'light' ? 'light' : 'dark';
    root.dataset.dalamudTheme = colorScheme;

    const winRounding = Math.max(0, pickNum(t.windowRounding, 0));
    const frmRounding = Math.max(0, pickNum(t.frameRounding, 0));
    const shellRadius = Math.max(0, pickNum(t.radiusShell != null ? t.radiusShell : t.windowRounding, 14));
    const ctrlRadius = Math.max(0, pickNum(t.radiusControl != null ? t.radiusControl : t.frameRounding, 8));
    const scaleVal = pickNum(t.scale, 1);
    const fontSizeVal = pickNum(t.fontSize, 13);
    const blurScaleVal = Math.max(0, pickNum(t.blurScale, 1));

    const decls = [
      ['--dalamud-color-scheme', colorScheme],
      ['--dalamud-window-bg', safeCssVal(t.windowBg)],
      ['--dalamud-child-bg', safeCssVal(t.childBg)],
      ['--dalamud-text', safeCssVal(t.text)],
      ['--dalamud-text-muted', safeCssVal(t.textMuted)],
      ['--dalamud-border', safeCssVal(t.border)],
      ['--dalamud-accent', safeCssVal(t.accent)],
      ['--dalamud-accent-hover', safeCssVal(t.accentHover)],
      ['--dalamud-accent-active', safeCssVal(t.accentActive)],
      ['--dalamud-header', safeCssVal(t.header)],
      ['--dalamud-frame-bg', safeCssVal(t.frameBg)],
      ['--dalamud-window-rounding', winRounding + 'px'],
      ['--dalamud-frame-rounding', frmRounding + 'px'],
      ['--dalamud-scale', String(scaleVal > 0 ? scaleVal : 1)],
      ['--dalamud-font-size', (fontSizeVal > 0 ? fontSizeVal : 13) + 'px'],
      ['--ui-accent', safeCssVal(t.accent)],
      ['--ui-accent-hover', safeCssVal(t.accentHover)],
      ['--ui-accent-soft', safeCssVal(t.accentSoft)],
      ['--ui-accent-glow', safeCssVal(t.accentGlow)],
      ['--ui-surface-acrylic', safeCssVal(t.surfaceAcrylic || t.windowBg)],
      ['--ui-surface-gaussian', safeCssVal(t.surfaceGaussian || t.childBg)],
      ['--ui-surface-glass', safeCssVal(t.surfaceGlass)],
      ['--ui-surface-control', safeCssVal(t.surfaceControl || t.frameBg)],
      ['--ui-text', safeCssVal(t.text)],
      ['--ui-text-muted', safeCssVal(t.textMuted)],
      ['--ui-border', safeCssVal(t.border)],
      ['--ui-radius-shell', shellRadius + 'px'],
      ['--ui-radius-control', ctrlRadius + 'px'],
      ['--ui-blur-scale', String(blurScaleVal)],
      ['--font-sans', safeCssVal(t.fontFamily)],
      ['--dalamud-font-family', safeCssVal(t.fontFamily)]
    ];

    const body = decls
      .filter((pair) => pair[1] !== '')
      .map((pair) => '  ' + pair[0] + ': ' + pair[1] + ';')
      .join('\n');
    const cssText = ':where(:root[data-dalamud-theme]:not([data-dalamud-theme-scope="isolated"])) {\n' + body + '\n}';

    let styleEl = existing;
    if (!styleEl) {
      styleEl = document.createElement('style');
      styleEl.id = THEME_STYLE_ID;
      const mount = document.head || root;
      mount.insertBefore(styleEl, mount.firstChild);
    }
    if (styleEl.textContent !== cssText) {
      styleEl.textContent = cssText;
    }
  };

  const notifyThemeListeners = (nextTheme) => {
    const prevBlur = themeState && themeState.blurScale != null ? Number(themeState.blurScale) : 1;
    const prevScale = themeState && themeState.scale != null ? Number(themeState.scale) : 1;
    themeState = nextTheme ? Object.freeze(Object.assign({}, nextTheme)) : null;
    applyThemeCss(themeState);
    const nextBlur = themeState && themeState.blurScale != null ? Number(themeState.blurScale) : 1;
    const nextScale = themeState && themeState.scale != null ? Number(themeState.scale) : 1;
    if (nextBlur !== prevBlur || nextScale !== prevScale) {
      scheduleRegions();
    }
    themeListeners.forEach((fn) => {
      try { fn(themeState); } catch (_) {}
    });
    try {
      window.dispatchEvent(new CustomEvent('dalamud:themeChanged', { detail: themeState }));
    } catch (_) {}
  };

  const cancelStreamFetch = (channel) => {
    streamPending.delete(channel);
    if (!streamPending.size && streamRaf) {
      cancelAnimationFrame(streamRaf);
      streamRaf = 0;
    }
    const meta = streamMeta[channel];
    if (meta) {
      clearTimeout(meta.timer);
      meta.timer = 0;
      meta.failures = 0;
    }
    streamInFlight.get(channel)?.abort();
    streamInFlight.delete(channel);
  };

  const fetchStreamChannel = async (channel) => {
    const meta = streamMeta[channel];
    if (!meta?.url || !streamListeners.has(channel) || streamInFlight.has(channel) ||
        meta.timer || meta.failures > 3 || streamBuffers[channel]?.seq >= meta.seq) return;
    const request = new AbortController();
    streamInFlight.set(channel, request);
    try {
      const sep = meta.url.includes('?') ? '&' : '?';
      const res = await fetch(meta.url + sep + 'seq=' + encodeURIComponent(String(meta.seq)),
        { cache: 'no-store', signal: request.signal });
      if (!res.ok) return;
      const seq = Number(res.headers?.get('X-Dalamud-Seq')) || meta.seq;
      const buffer = await res.arrayBuffer();
      if (request.signal.aborted || seq < meta.seq || streamBuffers[channel]?.seq >= seq) return;
      const entry = Object.freeze({ seq, length: buffer.byteLength, buffer });
      streamBuffers[channel] = entry;
      streamListeners.get(channel)?.forEach((fn) => {
        try { fn(entry, channel); } catch (_) {}
      });
    } catch (_) {
      // A missing shared buffer may be transient. Retry only the current revision.
    } finally {
      if (streamInFlight.get(channel) === request) {
        streamInFlight.delete(channel);
        const latest = streamMeta[channel];
        if (streamListeners.has(channel) && !(streamBuffers[channel]?.seq >= latest.seq)) {
          if (latest !== meta) {
            scheduleStreamFetch(channel);
          } else if (++meta.failures <= 3) {
            meta.timer = setTimeout(() => {
              meta.timer = 0;
              scheduleStreamFetch(channel);
            }, 100 * 2 ** (meta.failures - 1));
          }
        }
      }
    }
  };

  const flushStreams = () => {
    streamRaf = 0;
    const list = Array.from(streamPending);
    streamPending.clear();
    list.forEach(fetchStreamChannel);
  };

  const scheduleStreamFetch = (channel) => {
    streamPending.add(channel);
    if (!streamRaf) {
      streamRaf = requestAnimationFrame(flushStreams);
    }
  };

  const handleStreamTick = (channel, meta) => {
    if (!channel || !meta || typeof meta !== 'object') return;
    const url = String(meta.url || '');
    const seq = Number(meta.seq) || 0;
    const previous = streamMeta[channel];
    // A shared-memory resize changes the URL but keeps advancing the sequence.
    if (previous && (previous.seq > seq || (previous.seq === seq && previous.url === url))) return;
    if (previous && previous.url !== url) {
      cancelStreamFetch(channel);
    } else if (previous) {
      clearTimeout(previous.timer);
    }
    streamMeta[channel] = { url, seq, failures: 0, timer: 0 };
    if (streamListeners.has(channel)) {
      scheduleStreamFetch(channel);
    }
  };

  const handleInbound = (ev) => {
    let msg = ev && ev.data;
    if (typeof msg === 'string') {
      if (msg.indexOf('__dalamud') === -1) return;
      try { msg = JSON.parse(msg); } catch (_) { return; }
    }
    if (!msg || typeof msg !== 'object' || !msg.__dalamud) return;

    switch (msg.__dalamud) {
      case 'hydrate':
        if (msg.window && typeof msg.window === 'object') {
          notifyWindowListeners(msg.window);
        }
        if (msg.theme === null) {
          notifyThemeListeners(null);
        } else if (msg.theme && typeof msg.theme === 'object') {
          notifyThemeListeners(msg.theme);
        }
        if (msg.states && typeof msg.states === 'object') {
          Object.keys(msg.states).forEach((k) => {
            notifyChannelListeners(k, msg.states[k]);
          });
        }
        if (msg.streams && typeof msg.streams === 'object') {
          Object.keys(msg.streams).forEach((k) => {
            handleStreamTick(k, msg.streams[k]);
          });
        }
        break;
      case 'windowState':
        if (msg.window && typeof msg.window === 'object') {
          notifyWindowListeners(msg.window);
        }
        break;
      case 'state':
        if (typeof msg.channel === 'string') {
          notifyChannelListeners(msg.channel, msg.value);
        }
        break;
      case 'streamTick':
        if (typeof msg.channel === 'string') {
          handleStreamTick(msg.channel, msg);
        }
        break;
      case 'theme':
        if (msg.theme === null) {
          notifyThemeListeners(null);
        } else if (msg.theme && typeof msg.theme === 'object') {
          notifyThemeListeners(msg.theme);
        }
        break;
      case 'event':
        if (typeof msg.name === 'string') {
          notifyEventListeners(msg.name, msg.payload);
        }
        break;
      case 'invokeResult': {
        const entry = pendingInvokes.get(msg.reqId);
        if (!entry) break;
        pendingInvokes.delete(msg.reqId);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else if (msg.error && typeof msg.error === 'object') {
          entry.reject(new DalamudCommandError(msg.error.code, msg.error.message, msg.error.details));
        } else {
          entry.reject(new DalamudCommandError('COMMAND_ERROR', msg.error || 'Dalamud command failed'));
        }
        break;
      }
    }
  };

  const attachInbound = () => {
    if (window.chrome && window.chrome.webview && window.chrome.webview.addEventListener) {
      window.chrome.webview.addEventListener('message', handleInbound);
      return true;
    }
    return false;
  };

  attachInbound();

  const sendWindowCmd = (action, value) => {
    postInternal({
      __dalamud: 'windowCmd',
      action,
      value: value === undefined ? null : value
    });
  };

  const windowApi = Object.freeze({
    getSnapshot: () => windowState,
    subscribe(fn) {
      if (typeof fn !== 'function') return () => {};
      windowListeners.add(fn);
      return () => { windowListeners.delete(fn); };
    },
    setTopMost: (v) => sendWindowCmd('setTopMost', !!v),
    setPinned: (v) => sendWindowCmd('setPinned', !!v),
    setClickthrough: (v) => sendWindowCmd('setClickthrough', !!v),
    setOpacity: (v) => sendWindowCmd('setOpacity', Number(v)),
    setBackgroundBlur: (v) =>
      sendWindowCmd('setBackgroundBlur', v === null || v === undefined ? null : Number(v)),
    setShowTitleBar: (v) => sendWindowCmd('setShowTitleBar', !!v),
    setShowBorder: (v) => sendWindowCmd('setShowBorder', !!v),
    setResizable: (v) => sendWindowCmd('setResizable', !!v),
    beginDrag: () => sendWindowCmd('beginDrag', null),
    beginResize: (edge) => sendWindowCmd('beginResize', typeof edge === 'string' && edge ? edge : 'se'),
    openDevTools: () => sendWindowCmd('openDevTools', null),
    closeDevTools: () => sendWindowCmd('closeDevTools', null),
    toggleDevTools: () => sendWindowCmd('toggleDevTools', null),
    setSize: (width, height) => sendWindowCmd('setSize', { width: Number(width), height: Number(height) }),
    setSizeConstraints: (bounds) => sendWindowCmd('setSizeConstraints', bounds || null),
    close: () => sendWindowCmd('close', null)
  });

  const stateApi = Object.freeze({
    get: (channel) => channelValues[channel],
    subscribe(channel, fn) {
      if (typeof channel !== 'string' || typeof fn !== 'function') return () => {};
      let set = channelListeners.get(channel);
      if (!set) {
        set = new Set();
        channelListeners.set(channel, set);
      }
      set.add(fn);
      return () => {
        set.delete(fn);
        if (set.size === 0) channelListeners.delete(channel);
      };
    }
  });

  const streamApi = Object.freeze({
    getLatest: (channel) => streamBuffers[channel] || null,
    subscribe(channel, fn) {
      if (typeof channel !== 'string' || typeof fn !== 'function') return () => {};
      let set = streamListeners.get(channel);
      if (!set) {
        set = new Set();
        streamListeners.set(channel, set);
      }
      set.add(fn);
      const meta = streamMeta[channel];
      const cur = streamBuffers[channel];
      if (meta && (!cur || cur.seq !== meta.seq)) {
        scheduleStreamFetch(channel);
      }
      return () => {
        set.delete(fn);
        if (!set.size && streamListeners.get(channel) === set) {
          streamListeners.delete(channel);
          cancelStreamFetch(channel);
        }
      };
    }
  });

  const eventsApi = Object.freeze({
    listen(name, fn) {
      if (typeof name !== 'string' || !name || typeof fn !== 'function') return () => {};
      let set = eventListeners.get(name);
      if (!set) {
        set = new Set();
        eventListeners.set(name, set);
      }
      set.add(fn);
      return () => {
        set.delete(fn);
        if (set.size === 0) eventListeners.delete(name);
      };
    },
    once(name, fn) {
      if (typeof fn !== 'function') return () => {};
      let unlisten = () => {};
      unlisten = eventsApi.listen(name, (payload, evName) => {
        unlisten();
        fn(payload, evName);
      });
      return unlisten;
    },
    emit(name, payload) {
      if (typeof name !== 'string' || !name) return;
      postInternal({ __dalamud: 'event', name, payload: payload === undefined ? null : payload });
    }
  });

  const channelFactory = (channelName, options) => {
    const opts = options && typeof options === 'object' ? options : null;
    const transport = opts && opts.transport === 'stream' ? 'stream' : 'ipc';
    const initialVal = opts && 'initialValue' in opts ? opts.initialValue : undefined;
    if (transport === 'stream') {
      const decode = opts && typeof opts.decode === 'function' ? opts.decode : null;
      let cachedSeq = -1;
      let cachedVal = initialVal;
      const readStream = () => {
        const snap = streamApi.getLatest(channelName);
        if (!snap) return cachedSeq === -1 ? initialVal : cachedVal;
        if (snap.seq === cachedSeq) return cachedVal;
        cachedSeq = snap.seq;
        cachedVal = decode ? decode(new DataView(snap.buffer), snap.buffer) : snap;
        return cachedVal;
      };
      return Object.freeze({
        transport: 'stream',
        getSnapshot: readStream,
        subscribe: (fn) => streamApi.subscribe(channelName, () => fn(readStream(), channelName))
      });
    }
    const readIpc = () => {
      const v = stateApi.get(channelName);
      return v === undefined ? initialVal : v;
    };
    return Object.freeze({
      transport: 'ipc',
      getSnapshot: readIpc,
      subscribe: (fn) => stateApi.subscribe(channelName, () => fn(readIpc(), channelName))
    });
  };

  const themeApi = Object.freeze({
    getSnapshot: () => themeState,
    subscribe(fn) {
      if (typeof fn !== 'function') return () => {};
      themeListeners.add(fn);
      return () => { themeListeners.delete(fn); };
    }
  });

  const resourceUrl = (path) => {
    const clean = String(path || '').replace(/^\/+/, '');
    return 'https://dalamud.local/res/' + clean;
  };

  const invoke = (cmd, payload) => {
    if (typeof cmd !== 'string' || !cmd) {
      return Promise.reject(new Error('Invalid command name'));
    }
    const reqId = nextReqId++;
    return new Promise((resolve, reject) => {
      pendingInvokes.set(reqId, { resolve, reject });
      postInternal({
        __dalamud: 'invoke',
        reqId,
        cmd,
        payload: payload === undefined ? null : payload
      });
    });
  };

  const noDragSelector =
    'button, input, textarea, select, option, a, ' +
    '[contenteditable="true"], [data-dalamud-no-drag], [data-dalamud-resize]';
  document.addEventListener('mousedown', (e) => {
    if (e.button !== 0 || !e.target || !e.target.closest) return;
    const resizeEl = e.target.closest('[data-dalamud-resize]');
    if (resizeEl) {
      const rawEdge = (resizeEl.getAttribute('data-dalamud-resize') || '').trim().toLowerCase();
      e.preventDefault();
      sendWindowCmd('beginResize', rawEdge || 'se');
      return;
    }
    const dragEl = e.target.closest('[data-dalamud-drag]');
    if (!dragEl) return;
    if (e.target.closest(noDragSelector)) return;
    sendWindowCmd('beginDrag', null);
  }, true);

  let regionsRaf = 0;
  let lastRegionSig = '';
  let activeAnimCount = 0;
  let animSafetyTimer = 0;

  const getEffectiveOpacity = (el) => {
    let alpha = 1;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const cs = getComputedStyle(cur);
      if (!cs || cs.display === 'none' || cs.visibility === 'hidden') return 0;
      const op = parseFloat(cs.opacity);
      if (Number.isFinite(op)) alpha *= op;
      if (alpha <= 0.01) return 0;
      cur = cur.parentElement;
    }
    return Math.max(0, Math.min(1, alpha));
  };

  const numAttr = (el, name, fallback) => {
    const raw = el.getAttribute(name);
    if (raw === null || raw === '') return fallback;
    const v = parseFloat(raw);
    return Number.isFinite(v) ? v : fallback;
  };

  const parseCssColorRgba = (raw) => {
    if (!raw || typeof raw !== 'string') return 0;
    const s = raw.trim().toLowerCase();
    if (!s || s === 'transparent' || s === 'none') return 0;
    let r = 0, g = 0, b = 0, a = 255;
    if (s[0] === '#') {
      const h = s.slice(1);
      if (h.length === 3 || h.length === 4) {
        r = parseInt(h[0] + h[0], 16);
        g = parseInt(h[1] + h[1], 16);
        b = parseInt(h[2] + h[2], 16);
        a = h.length === 4 ? parseInt(h[3] + h[3], 16) : 255;
      } else if (h.length === 6 || h.length === 8) {
        r = parseInt(h.slice(0, 2), 16);
        g = parseInt(h.slice(2, 4), 16);
        b = parseInt(h.slice(4, 6), 16);
        a = h.length === 8 ? parseInt(h.slice(6, 8), 16) : 255;
      } else {
        return 0;
      }
    } else {
      const m = s.match(/^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,\s/]+([\d.]+))?\s*\)$/);
      if (!m) return 0;
      r = Math.max(0, Math.min(255, Math.round(parseFloat(m[1]))));
      g = Math.max(0, Math.min(255, Math.round(parseFloat(m[2]))));
      b = Math.max(0, Math.min(255, Math.round(parseFloat(m[3]))));
      const af = m[4] !== undefined ? parseFloat(m[4]) : 1;
      a = Math.max(0, Math.min(255, Math.round((Number.isFinite(af) ? af : 1) * 255)));
    }
    if (!Number.isFinite(r) || !Number.isFinite(g) || !Number.isFinite(b) || !Number.isFinite(a) || a <= 0) {
      return 0;
    }
    return (((r & 255) << 24) | ((g & 255) << 16) | ((b & 255) << 8) | (a & 255)) >>> 0;
  };

  const detectBackgroundColor = () => {
    const explicit = document.querySelector('[data-dalamud-bg]');
    if (explicit) {
      const v = parseCssColorRgba(explicit.getAttribute('data-dalamud-bg'));
      if ((v & 255) > 0) return v;
    }
    const candidates = [document.body, document.documentElement];
    for (const el of candidates) {
      if (!el) continue;
      const cs = getComputedStyle(el);
      if (!cs) continue;
      const v = parseCssColorRgba(cs.backgroundColor);
      if ((v & 255) > 0) return v;
    }
    return 0;
  };

  const getClippedRect = (el) => {
    const raw = el.getBoundingClientRect();
    // Off-screen controls cannot participate in hit testing. Skip walking their clipping ancestors.
    if (!raw || raw.width < 1 || raw.height < 1 ||
        raw.bottom <= 0 || raw.right <= 0 || raw.top >= window.innerHeight || raw.left >= window.innerWidth) return null;
    let left = raw.left;
    let top = raw.top;
    let right = raw.right;
    let bottom = raw.bottom;
    if (!el.matches || !el.matches(':popover-open')) {
      let cur = el.parentElement;
      while (cur && cur !== document.documentElement) {
        const cs = getComputedStyle(cur);
        if (cs) {
          const ox = cs.overflowX;
          const oy = cs.overflowY;
          const clipsX = ox === 'hidden' || ox === 'auto' || ox === 'scroll' || ox === 'clip';
          const clipsY = oy === 'hidden' || oy === 'auto' || oy === 'scroll' || oy === 'clip';
          if (clipsX || clipsY) {
            const cr = cur.getBoundingClientRect();
            if (clipsX) {
              left = Math.max(left, cr.left);
              right = Math.min(right, cr.right);
            }
            if (clipsY) {
              top = Math.max(top, cr.top);
              bottom = Math.min(bottom, cr.bottom);
            }
          }
        }
        if (cur === document.body || (cur.matches && cur.matches(':popover-open'))) break;
        cur = cur.parentElement;
      }
    }
    const width = right - left;
    const height = bottom - top;
    if (width < 1 || height < 1) return null;
    return { left, top, width, height };
  };

  const collectRegions = () => {
    if (!document.documentElement) return;

    const backdrop = [];
    document.querySelectorAll('[data-dalamud-material], [data-dalamud-blur]').forEach((el) => {
      const r = getClippedRect(el);
      if (!r) return;
      const effOp = getEffectiveOpacity(el);
      if (effOp < 0.06) return;

      const rawMat = el.getAttribute('data-dalamud-material');
      const material = rawMat ? rawMat.trim().toLowerCase() : 'acrylic';
      if (!material || material === 'none') return;

      const rawS = el.getAttribute('data-dalamud-blur');
      const defaultStrength = material === 'gaussian' ? 6.0 : (material === 'acrylic' ? 4.0 : 1.0);
      const parsedS = rawS === null || rawS === '' ? defaultStrength : parseFloat(rawS);
      const strength = Number.isFinite(parsedS) ? parsedS : defaultStrength;
      const rawBlurScale = themeState && themeState.blurScale != null ? Number(themeState.blurScale) : 1;
      const blurScale = Number.isFinite(rawBlurScale) ? Math.max(0, rawBlurScale) : 1;
      const scaledStrength = Math.round(strength * effOp * blurScale * 100) / 100;
      if (material === 'acrylic' && scaledStrength <= 0.04) return;
      if (material === 'gaussian' && scaledStrength <= 0.12) return;

      const rawR = el.getAttribute('data-dalamud-blur-rounding');
      const parsedR = rawR !== null
        ? parseFloat(rawR)
        : parseFloat(getComputedStyle(el).borderTopLeftRadius || '0');
      let rounding = Number.isFinite(parsedR) ? parsedR : 0;
      let corners = 15;
      // CSS clips children at the padding edge. The native backdrop is drawn
      // separately, so only inherit the shell corners touched by this panel.
      const shell = el.closest('[data-dalamud-window]');
      if (shell && shell !== el && rounding === 0 && (material === 'acrylic' || material === 'gaussian')) {
        const style = getComputedStyle(shell);
        const radius = parseFloat(style.borderTopLeftRadius);
        if (radius > 0 && style.overflowX === 'hidden' && style.overflowY === 'hidden') {
          const box = shell.getBoundingClientRect();
          const inset = parseFloat(style.borderLeftWidth) || 0;
          const left = r.left <= box.left + inset + 0.5;
          const top = r.top <= box.top + inset + 0.5;
          const right = r.left + r.width >= box.right - inset - 0.5;
          const bottom = r.top + r.height >= box.bottom - inset - 0.5;
          corners = (top && left ? 1 : 0) | (top && right ? 2 : 0) |
                    (bottom && left ? 4 : 0) | (bottom && right ? 8 : 0);
          if (corners) rounding = Math.max(0, radius - inset);
        }
      }

      const entry = {
        material,
        x: Math.round(r.left),
        y: Math.round(r.top),
        w: Math.round(r.width),
        h: Math.round(r.height),
        rounding: Math.round(rounding * 10) / 10,
        corners,
        strength: scaledStrength,
        noise: Math.round(numAttr(el, 'data-dalamud-blur-noise', 0.17) * effOp * 100) / 100,
        refraction: Math.round(numAttr(el, 'data-dalamud-refraction', 16.0) * effOp * 100) / 100,
        chroma: Math.round(numAttr(el, 'data-dalamud-chroma', 2.5) * effOp * 100) / 100,
        edge: numAttr(el, 'data-dalamud-edge', 28.0),
        warp: Math.round(numAttr(el, 'data-dalamud-warp', 1.2) * effOp * 100) / 100,
        materialId: Math.round(numAttr(el, 'data-dalamud-material-id', 1.0) * effOp * 100) / 100,
        tintStrength: Math.round(numAttr(el, 'data-dalamud-tint-strength', 0.08) * effOp * 100) / 100,
        glowStrength: Math.round(numAttr(el, 'data-dalamud-glow-strength', 0.38) * effOp * 100) / 100,
        glowRadius: numAttr(el, 'data-dalamud-glow-radius', 90.0)
      };
      const tintAttr = el.getAttribute('data-dalamud-tint');
      if (tintAttr) entry.tint = tintAttr.trim();
      const glowAttr = el.getAttribute('data-dalamud-glow');
      if (glowAttr) entry.glow = glowAttr.trim();
      backdrop.push(entry);
    });

    const collectRects = (selector) => {
      const out = [];
      document.querySelectorAll(selector).forEach((el) => {
        const r = getClippedRect(el);
        if (!r || getEffectiveOpacity(el) < 0.06) return;
        out.push({
          x: Math.round(r.left),
          y: Math.round(r.top),
          w: Math.round(r.width),
          h: Math.round(r.height)
        });
      });
      return out;
    };

    const parsePxStyle = (val) => {
      if (!val || !val.endsWith('px')) return null;
      const n = parseFloat(val);
      return Number.isFinite(n) && n > 0 ? Math.round(n) : null;
    };
    const detectSizeConstraints = () => {
      const winEl = document.querySelector('[data-dalamud-window]');
      if (!winEl) return null;
      const cs = getComputedStyle(winEl);
      const out = {};
      const minW = parsePxStyle(cs.minWidth);
      const minH = parsePxStyle(cs.minHeight);
      const maxW = parsePxStyle(cs.maxWidth);
      const maxH = parsePxStyle(cs.maxHeight);
      if (minW !== null) out.minWidth = minW;
      if (minH !== null) out.minHeight = minH;
      if (maxW !== null) out.maxWidth = maxW;
      if (maxH !== null) out.maxHeight = maxH;
      return Object.keys(out).length ? out : null;
    };

    const interactive = collectRects('[data-dalamud-interactive], [data-dalamud-resize]');
    const passthrough = collectRects('[data-dalamud-passthrough]');
    const bgColor = detectBackgroundColor();
    const sizeConstraints = detectSizeConstraints();
    const sig = JSON.stringify({ bgColor, sizeConstraints, backdrop, interactive, passthrough });
    if (sig === lastRegionSig) return;
    lastRegionSig = sig;
    const msg = { __dalamud: 'regions', bgColor, backdrop, interactive, passthrough };
    if (sizeConstraints) msg.sizeConstraints = sizeConstraints;
    postInternal(msg);
  };

  const scheduleRegions = () => {
    if (regionsRaf) return;
    // Motion updates, DOM observers and CSS animations share one frame callback.
    // Keep ticking even when the region signature has not changed yet.
    regionsRaf = requestAnimationFrame(() => {
      regionsRaf = 0;
      if (activeAnimCount > 0) scheduleRegions();
      collectRegions();
    });
  };

  const startAnimTracking = () => {
    activeAnimCount++;
    if (animSafetyTimer) clearTimeout(animSafetyTimer);
    animSafetyTimer = setTimeout(() => { activeAnimCount = 0; }, 2500);
    scheduleRegions();
  };

  const stopAnimTracking = () => {
    if (activeAnimCount > 0) activeAnimCount--;
    scheduleRegions();
  };

  window.dalamud = Object.freeze({
    version: 3,
    CommandError: DalamudCommandError,
    window: windowApi,
    events: eventsApi,
    state: stateApi,
    stream: streamApi,
    channel: channelFactory,
    theme: themeApi,
    resourceUrl,
    invoke,
    refreshRegions: scheduleRegions
  });

  try {
    window.dispatchEvent(new CustomEvent('dalamud:ready'));
  } catch (_) {}

  const wireObservers = () => {
    if (!document.documentElement) return;
    if (typeof MutationObserver !== 'undefined') {
      const mo = new MutationObserver(scheduleRegions);
      mo.observe(document.documentElement, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: [
          'data-dalamud-material',
          'data-dalamud-blur',
          'data-dalamud-blur-noise',
          'data-dalamud-blur-rounding',
          'data-dalamud-refraction',
          'data-dalamud-chroma',
          'data-dalamud-edge',
          'data-dalamud-warp',
          'data-dalamud-material-id',
          'data-dalamud-tint',
          'data-dalamud-tint-strength',
          'data-dalamud-glow',
          'data-dalamud-glow-strength',
          'data-dalamud-glow-radius',
          'data-dalamud-interactive',
          'data-dalamud-resize',
          'data-dalamud-passthrough',
          'data-dalamud-window',
          'data-dalamud-bg',
          'style',
          'class',
          'hidden'
        ]
      });
    }
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(scheduleRegions);
      ro.observe(document.documentElement);
    }
  };

  window.addEventListener('resize', scheduleRegions);
  window.addEventListener('scroll', scheduleRegions, { capture: true, passive: true });
  document.addEventListener('scroll', scheduleRegions, true);
  document.addEventListener('transitionrun', startAnimTracking, true);
  document.addEventListener('animationstart', startAnimTracking, true);
  document.addEventListener('transitionend', stopAnimTracking, true);
  document.addEventListener('transitioncancel', stopAnimTracking, true);
  document.addEventListener('animationend', stopAnimTracking, true);
  document.addEventListener('animationcancel', stopAnimTracking, true);

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      attachInbound();
      wireObservers();
      postInternal({ __dalamud: 'ready' });
      scheduleRegions();
    }, { once: true });
  } else {
    wireObservers();
    postInternal({ __dalamud: 'ready' });
    scheduleRegions();
  }
})();
