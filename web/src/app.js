import { h, render } from 'preact';
import { useState, useRef, useEffect } from 'preact/hooks';
import htm from 'htm';
import * as tus from 'tus-js-client';

const html = htm.bind(h);

const LEGACY_TOKEN_KEY = 'tmpshare.token';
const THEME_KEY = 'tmpshare.theme';
const CHUNK = 64 * 1024 * 1024;
const TOAST_MS = 2800;

const EXPIRY_PRESETS = ['1h', '24h', '7d', '30d'];

function parseDurationSecs(s) {
  const m = /^(\d+)(m|h|d)$/.exec(s || '');
  if (!m) return 0;
  const mul = m[2] === 'd' ? 86400 : m[2] === 'h' ? 3600 : 60;
  return Number(m[1]) * mul;
}

function buildExpiryPresets(maxExp) {
  const maxSecs = parseDurationSecs(maxExp);
  if (!maxSecs) return EXPIRY_PRESETS;
  const list = EXPIRY_PRESETS.filter(p => parseDurationSecs(p) <= maxSecs);
  if (maxExp && !list.includes(maxExp)) list.push(maxExp);
  return list.length > 0 ? list : [maxExp];
}

function buildShellSnippet(origin, defaultExp, presets) {
  const def = defaultExp || '7d';
  const menu = presets.map((p, i) => `${i + 1}) ${p}`).join('  ');
  const cases = presets.map((p, i) => `        ${i + 1}) exp="${p}" ;;`).join('\n');
  return [
    `export TMPSHARE_URL="${origin}"`,
    `export TMPSHARE_TOKEN="…"`,
    ``,
    `tmpshare() {`,
    `  local file="" exp="" vis="" pw="" ch="" unpack="" q name`,
    `  local -a hdrs=(-H "X-Auth-Token: $TMPSHARE_TOKEN")`,
    `  while [ $# -gt 0 ]; do`,
    `    case "$1" in`,
    `      -e|--expires) exp="\${2:?missing value for $1}"; shift 2 ;;`,
    `      -v|--visibility) vis="\${2:?missing value for $1}"; shift 2 ;;`,
    `      --public|--users|--private) vis="\${1#--}"; shift ;;`,
    `      -p|--password) pw="\${2:?missing value for $1}"; shift 2 ;;`,
    `      -w|--rw) ch="rw"; shift ;;`,
    `      -u|--unpack) unpack=1; shift ;;`,
    `      -r|--raw) unpack=0; shift ;;`,
    `      -h|--help)`,
    `        printf 'usage: tmpshare [-e dur] [-v public|users|private] [-p pass] [-w] [-u|-r] <file> [dur]\\n' >&2`,
    `        return 0 ;;`,
    `      --) shift; break ;;`,
    `      -*) printf 'tmpshare: unknown option: %s\\n' "$1" >&2; return 2 ;;`,
    `      *)`,
    `        if [ -z "$file" ]; then file="$1"`,
    `        elif [ -z "$exp" ]; then exp="$1"`,
    `        else printf 'tmpshare: unexpected argument: %s\\n' "$1" >&2; return 2`,
    `        fi`,
    `        shift ;;`,
    `    esac`,
    `  done`,
    `  [ -z "$file" ] && [ $# -gt 0 ] && { file="$1"; shift; }`,
    `  [ -z "$exp" ] && [ $# -gt 0 ] && exp="$1"`,
    `  if [ -z "$file" ]; then`,
    `    printf 'usage: tmpshare [-e dur] [-v public|users|private] [-p pass] [-w] [-u|-r] <file> [dur]\\n' >&2`,
    `    return 2`,
    `  fi`,
    `  if [ ! -f "$file" ]; then`,
    `    printf 'tmpshare: file not found: %s\\n' "$file" >&2`,
    `    return 1`,
    `  fi`,
    `  if [ -z "$exp" ]; then`,
    `    if [ -t 0 ]; then`,
    `      printf 'Retention — ${menu}  or custom [${def}]: ' >&2`,
    `      read -r exp || return 1`,
    `      case "$exp" in`,
    `        "") exp="${def}" ;;`,
    cases,
    `      esac`,
    `    else`,
    `      exp="${def}"`,
    `    fi`,
    `  fi`,
    `  q="?expires=$exp"`,
    `  case "$file" in`,
    `    *.zip|*.ZIP) [ -n "$unpack" ] && q="\${q}&unpack=$unpack" ;;`,
    `  esac`,
    `  [ -n "$vis" ] && q="\${q}&visibility=$vis"`,
    `  [ -n "$ch" ] && q="\${q}&channel=$ch"`,
    `  [ -n "$pw" ] && hdrs+=(-H "X-Share-Password: $pw")`,
    `  name=$(basename "$file"); name=\${name// /_}`,
    `  curl --fail-with-body -sS -T "$file" "\${hdrs[@]}" "\${TMPSHARE_URL:-${origin}}/u/\${name}\${q}"`,
    `}`,
    ``,
    `tmpshare-rev() {`,
    `  local unpack="" key file name q=""`,
    `  case "\${1:-}" in -u|--unpack) unpack=1; shift ;; -r|--raw) unpack=0; shift ;; esac`,
    `  key="\${1:?usage: tmpshare-rev [-u|-r] <key> <file>}"`,
    `  file="\${2:?usage: tmpshare-rev [-u|-r] <key> <file>}"`,
    `  if [ ! -f "$file" ]; then`,
    `    printf 'tmpshare-rev: file not found: %s\\n' "$file" >&2`,
    `    return 1`,
    `  fi`,
    `  case "$file" in`,
    `    *.zip|*.ZIP) [ -n "$unpack" ] && q="?unpack=$unpack" ;;`,
    `  esac`,
    `  name=$(basename "$file"); name=\${name// /_}`,
    `  curl --fail-with-body -sS -T "$file" -H "X-Auth-Token: $TMPSHARE_TOKEN" \\`,
    `    "\${TMPSHARE_URL:-${origin}}/u/\${key}/\${name}\${q}"`,
    `}`,
    ``,
    `tmpshare-set() {`,
    `  local key="\${1:?usage: tmpshare-set <key> [-e dur] [-v vis] [-p pass|--no-password] [-w|--ro]}"`,
    `  shift`,
    `  local exp="" vis="" pw="" has_pw=0 ch="" esc`,
    `  local -a fields=()`,
    `  while [ $# -gt 0 ]; do`,
    `    case "$1" in`,
    `      -e|--expires) exp="\${2:?missing value for $1}"; shift 2 ;;`,
    `      -v|--visibility) vis="\${2:?missing value for $1}"; shift 2 ;;`,
    `      --public|--users|--private) vis="\${1#--}"; shift ;;`,
    `      -p|--password) pw="\${2:?missing value for $1}"; has_pw=1; shift 2 ;;`,
    `      --no-password) pw=""; has_pw=1; shift ;;`,
    `      -w|--rw) ch="rw"; shift ;;`,
    `      --ro) ch="ro"; shift ;;`,
    `      *) printf 'tmpshare-set: unknown option: %s\\n' "$1" >&2; return 2 ;;`,
    `    esac`,
    `  done`,
    `  [ -n "$exp" ] && fields+=("\\"expires\\":\\"$exp\\"")`,
    `  [ -n "$vis" ] && fields+=("\\"visibility\\":\\"$vis\\"")`,
    `  [ -n "$ch" ] && fields+=("\\"channel\\":\\"$ch\\"")`,
    `  if [ "$has_pw" -eq 1 ]; then`,
    `    esc=\${pw//\\\\/\\\\\\\\}; esc=\${esc//\\"/\\\\\\"}`,
    `    fields+=("\\"password\\":\\"$esc\\"")`,
    `  fi`,
    `  if [ "\${#fields[@]}" -eq 0 ]; then`,
    `    printf 'usage: tmpshare-set <key> [-e dur] [-v vis] [-p pass|--no-password] [-w|--ro]\\n' >&2`,
    `    return 2`,
    `  fi`,
    `  local IFS=,`,
    `  curl --fail-with-body -sS -X PATCH -H "X-Auth-Token: $TMPSHARE_TOKEN" \\`,
    `    -H "Content-Type: application/json" -d "{\${fields[*]}}" \\`,
    `    "\${TMPSHARE_URL:-${origin}}/api/$key"`,
    `}`,
    ``,
    `tmpshare-rm() {`,
    `  curl --fail-with-body -sS -X DELETE -H "X-Auth-Token: $TMPSHARE_TOKEN" \\`,
    `    "\${TMPSHARE_URL:-${origin}}/api/\${1:?usage: tmpshare-rm <key>}"`,
    `}`,
  ].join('\n');
}
const VISIBILITIES = [
  ['public', 'Public · lien'],
  ['users', 'Utilisateurs SSO'],
  ['private', 'Privé · moi'],
];
const VISIBILITY_LABEL = Object.fromEntries(VISIBILITIES);

const LOGIN_ERRORS = {
  forbidden: "Votre compte SSO ne figure dans aucun des groupes autorisés pour tmpshare.",
  failed: 'Échec de la connexion SSO.',
};

function fmtSize(n) {
  if (n == null) return '—';
  if (n === 0) return '0 B';
  const u = ['B', 'Kio', 'Mio', 'Gio', 'Tio'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(n < 10 && i > 0 ? 1 : 0).replace('.', ',') + ' ' + u[i];
}

function fmtSpeed(b) { return (b > 0 ? fmtSize(b) : '0 B') + '/s'; }

function fmtETA(secs) {
  if (!isFinite(secs) || secs < 0) return '—';
  const s = Math.floor(secs);
  if (s < 60) return s + ' s';
  const m = Math.floor(s / 60);
  if (m < 60) return m + ' m ' + String(s % 60).padStart(2, '0') + ' s';
  const hr = Math.floor(m / 60);
  return hr + ' h ' + String(m % 60).padStart(2, '0') + ' m';
}

function fmtShortDate(iso) {
  const d = new Date(iso);
  return d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' }) + ' ' +
    d.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' });
}

function fmtRelativePast(iso) {
  const secs = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (secs < 45) return "à l'instant";
  const mins = Math.floor(secs / 60);
  if (mins < 60) return 'il y a ' + mins + ' min';
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return 'il y a ' + hrs + ' h';
  return 'il y a ' + Math.floor(hrs / 24) + ' j';
}

function computeLease(file, nowMs) {
  const expMs = new Date(file.expires_at).getTime();
  const remSecs = Math.max(0, Math.floor((expMs - nowMs) / 1000));
  const totalSecs = Math.max(1, Number(file.lease_seconds) || 604800);
  const ratio = Math.min(100, Math.max(4, Math.round((remSecs / totalSecs) * 100)));

  let label = '';
  if (remSecs < 60) label = 'dans ' + remSecs + ' s';
  else if (remSecs < 3600) label = 'dans ' + Math.ceil(remSecs / 60) + ' min';
  else if (remSecs < 86400) label = 'dans ' + Math.round(remSecs / 3600) + ' h';
  else label = 'dans ' + Math.round(remSecs / 86400) + ' j';

  let state = '';
  if (remSecs < 7200) state = 'is-urgent';
  else if (remSecs < 86400) state = 'is-soon';

  return { label, ratio, state };
}

function readPref(key, fallback) {
  try {
    return localStorage.getItem(key) || fallback;
  } catch (_) {
    return fallback;
  }
}

function writePref(key, value) {
  try { localStorage.setItem(key, value); } catch (_) {}
}

function Icon({ name, large }) {
  const cls = large ? 'icon-lg' : 'icon';
  const paths = {
    slash: html`<path d="M12.5 4.5 7.5 15.5"/><path d="M4.5 8h3M12.5 12h3"/>`,
    terminal: html`<path d="m6 7 4 3-4 3m5.5 0h3"/><rect x="2.5" y="3.5" width="15" height="13" rx="2"/>`,
    theme: html`<circle cx="10" cy="10" r="6.5"/><path d="M10 3.5a6.5 6.5 0 0 1 0 13z" fill="currentColor" stroke="none"/>`,
    upload: html`<path d="M10 13V4.5m-3.5 3.5L10 4.5 13.5 8M4 14.5v1a1.5 1.5 0 0 0 1.5 1.5h9a1.5 1.5 0 0 0 1.5-1.5v-1"/>`,
    rev: html`<path d="M10 13.5V5m-3 3 3-3 3 3M4.5 15.5h11"/>`,
    search: html`<circle cx="9" cy="9" r="5.5"/><path d="m13.2 13.2 3.3 3.3"/>`,
    doc: html`<rect x="3" y="3.5" width="14" height="13" rx="1.5"/><path d="M3 7.5h14M7 11.5h6M7 14h4"/>`,
    folder: html`<path d="M3 6.5A1.5 1.5 0 0 1 4.5 5h3.6l1.5 1.8h5.9A1.5 1.5 0 0 1 17 8.3v6.2a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 3 14.5z"/>`,
    file: html`<path d="M5.5 3.5h6l3.5 3.5v9.5h-9.5z"/><path d="M11.5 3.5V7H15"/>`,
    image: html`<rect x="3.5" y="4" width="13" height="12" rx="1.5"/><circle cx="7.5" cy="8" r="1.2"/><path d="m4.5 14 4-3.8 3 2.8 2.5-2 2.5 3"/>`,
    chat: html`<path d="M4 5h12v8.5H8.5L5 16.5v-3H4z"/>`,
    lock: html`<rect x="4.5" y="9" width="11" height="7.5" rx="1.5"/><path d="M7 9V6.5a3 3 0 0 1 6 0V9"/>`,
    chev: html`<path d="m6 8 4 4 4-4"/>`,
    sliders: html`<path d="M4 6h12M4 10h12M4 14h12"/>`,
    trash: html`<path d="M4.5 6h11M8 6V4.5h4V6m-5.5 0 .6 9.5h5.8L13.5 6"/>`,
    alert: html`<circle cx="10" cy="10" r="7.5"/><path d="M10 6.5v4M10 13.5h.01"/>`,
    link: html`<path d="M8.5 11.5a3.5 3.5 0 0 0 5 0l2-2a3.5 3.5 0 0 0-5-5l-1 1"/><path d="M11.5 8.5a3.5 3.5 0 0 0-5 0l-2 2a3.5 3.5 0 0 0 5 5l1-1"/>`,
  };
  return html`
    <svg class=${cls} viewBox="0 0 20 20" fill="none" stroke="currentColor"
         stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      ${paths[name] || paths.file}
    </svg>
  `;
}

function Topbar({ onTheme, authed, user, isAdmin, cliOpen, onToggleCli, onLogout, version }) {
  return html`
    <header class="topbar">
      <div class="topbar-inner">
        <a class="brand" href="/">
          <span class="brand-logo"><${Icon} name="slash" /></span>
          <span>tmp<span class="brand-slash">/</span>share</span>
          ${version && html`<span class="version-pill">${version}</span>`}
        </a>
        <div class="topbar-actions">
          ${authed && html`
            <button type="button" class="shell-btn" onClick=${onToggleCli} aria-expanded=${String(cliOpen)}>
              <${Icon} name="terminal" />
              <span class="cli-label">CLI & API</span>
            </button>
          `}
          <button type="button" class="shell-btn shell-btn-icon" onClick=${onTheme} title="Changer de thème" aria-label="Changer de thème">
            <${Icon} name="theme" />
          </button>
          ${authed && html`
            <span class="user-chip">
              <span>${user || 'jeton'}</span>
              ${isAdmin && html`<span class="role-badge">ADMIN</span>`}
            </span>
            <button type="button" class="shell-btn" onClick=${onLogout}>Déconnexion</button>
          `}
        </div>
      </div>
    </header>
  `;
}

function App() {
  const [theme, setTheme] = useState(() => {
    const saved = readPref(THEME_KEY, '');
    if (saved === 'dark' || saved === 'light') return saved;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  });

  const [authMode, setAuthMode] = useState('loading');
  const [authState, setAuthState] = useState('idle');
  const [authMethods, setAuthMethods] = useState([]);
  const [sessionMethod, setSessionMethod] = useState('');
  const [user, setUser] = useState('');
  const [isAdmin, setIsAdmin] = useState(false);
  const [draftToken, setDraftToken] = useState('');

  const [expires, setExpires] = useState('7d');
  const [defaultExpires, setDefaultExpires] = useState('7d');
  const [maxExpires, setMaxExpires] = useState('30d');
  const [visibility, setVisibility] = useState('public');
  const [password, setPassword] = useState('');
  const [unpackZip, setUnpackZip] = useState(false);
  const [channelRW, setChannelRW] = useState(false);

  const [uploads, setUploads] = useState([]);
  const [files, setFiles] = useState([]);
  const [freshKeys, setFreshKeys] = useState({});
  const [expandedKey, setExpandedKey] = useState('');
  const [filesErr, setFilesErr] = useState('');
  const [sseConnected, setSseConnected] = useState(false);
  const [cliOpen, setCliOpen] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [showAll, setShowAll] = useState(true);
  const [kindFilter, setKindFilter] = useState('all');

  const [dragOver, setDragOver] = useState(false);
  const [dropRowKey, setDropRowKey] = useState('');
  const [toast, setToast] = useState(null);
  const [version, setVersion] = useState('');
  const [nowMs, setNowMs] = useState(() => Date.now());

  const [loginError] = useState(() => {
    const params = new URLSearchParams(location.search);
    return params.get('login_error') || params.get('state');
  });

  const fileInputRef = useRef(null);
  const replaceInputRef = useRef(null);
  const replaceTargetRef = useRef('');
  const toastTimer = useRef(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 30000);
    return () => clearInterval(id);
  }, []);

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    writePref(THEME_KEY, next);
  };

  const showToast = (text, copyUrl) => {
    setToast({ text, copyUrl: copyUrl || '' });
    if (toastTimer.current) clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), TOAST_MS);
  };

  const markFresh = (key) => {
    if (!key) return;
    setFreshKeys(prev => ({ ...prev, [key]: true }));
    setTimeout(() => {
      setFreshKeys(prev => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }, 2400);
  };

  const applySession = (data) => {
    setSessionMethod(data.method || '');
    setUser(data.user || '');
    setIsAdmin(!!data.admin);
    setVisibility(data.default_visibility || 'public');
    if (data.default_expires) {
      setExpires(data.default_expires);
      setDefaultExpires(data.default_expires);
    }
    if (data.max_expires) setMaxExpires(data.max_expires);
    setAuthMode('authed');
  };

  useEffect(() => {
    if (loginError) history.replaceState(null, '', location.pathname);
    (async () => {
      const legacy = readPref(LEGACY_TOKEN_KEY, '');
      if (legacy) {
        try {
          const r = await fetch('/auth', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: legacy }),
          });
          localStorage.removeItem(LEGACY_TOKEN_KEY);
          if (r.ok) {
            const data = await r.json();
            setAuthMethods(data.methods || []);
            applySession(data);
            return;
          }
        } catch (_) {}
      }
      try {
        const r = await fetch('/auth');
        const data = await r.json();
        setAuthMethods(data.methods || []);
        if (!r.ok) {
          setAuthMode('no-token');
          return;
        }
        applySession(data);
      } catch (_) {
        setAuthMode('no-token');
      }
    })();
  }, []);

  useEffect(() => {
    fetch('/version')
      .then(r => (r.ok ? r.json() : null))
      .then(d => d && setVersion(d.version))
      .catch(() => {});
  }, []);

  const loadFiles = async () => {
    try {
      const r = await fetch('/list');
      if (r.status === 401) {
        setAuthMode('no-token');
        return;
      }
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const data = await r.json();
      const sorted = (data.files || []).slice().sort(
        (a, b) => new Date(b.updated_at || b.created_at) - new Date(a.updated_at || a.created_at),
      );
      setFiles(sorted);
      setFilesErr('');
    } catch (e) {
      setFilesErr(String(e.message || e));
    }
  };

  useEffect(() => {
    if (authMode !== 'authed') return;
    loadFiles();
    const es = new EventSource('/events');
    es.addEventListener('connected', () => setSseConnected(true));
    const onChange = (ev) => {
      try {
        const payload = JSON.parse(ev.data || '{}');
        if (payload.key && (ev.type === 'created' || ev.type === 'revision')) {
          markFresh(payload.key);
        }
      } catch (_) {}
      loadFiles();
    };
    ['created', 'revision', 'updated', 'data', 'deleted'].forEach(t => es.addEventListener(t, onChange));
    es.onerror = () => setSseConnected(false);
    return () => {
      setSseConnected(false);
      es.close();
    };
  }, [authMode]);

  const submitToken = async () => {
    const t = draftToken.trim();
    if (!t) return;
    setAuthState('checking');
    try {
      const r = await fetch('/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: t }),
      });
      if (r.status === 401) { setAuthState('bad'); return; }
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const data = await r.json();
      setDraftToken('');
      setAuthState('idle');
      applySession(data);
    } catch (_) {
      setAuthState('bad');
    }
  };

  const logout = async () => {
    if (uploads.some(u => u.status === 'uploading') &&
        !confirm('Des transferts sont en cours. Fermer la session ?')) return;
    if (sessionMethod === 'oidc') {
      try {
        const r = await fetch('/oidc/logout', { method: 'POST' });
        const data = await r.json();
        location.assign(data.redirect || '/');
      } catch (_) {
        showToast('Échec de la déconnexion');
      }
      return;
    }
    await fetch('/auth/logout', { method: 'POST' }).catch(() => {});
    setUploads([]);
    setFiles([]);
    setAuthMode('no-token');
  };

  const copyText = async (text, label) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label || 'Copié dans le presse-papiers');
      return true;
    } catch (_) {
      showToast('Copie manuelle requise', text);
      return false;
    }
  };

  const startUpload = (file, replaceKey = '') => {
    const id = Math.random().toString(36).slice(2, 10);
    const meta = {
      filename: file.name,
      filetype: file.type || 'application/octet-stream',
    };
    if (replaceKey) {
      meta.replace = replaceKey;
    } else {
      if (expires.trim()) meta.expires = expires.trim();
      meta.visibility = visibility;
      meta.channel = channelRW ? 'rw' : 'ro';
      if (password.trim()) meta.password = password.trim();
      if (unpackZip && file.name.toLowerCase().endsWith('.zip')) {
        meta.unpack = '1';
      }
    }

    const upd = (patch) => setUploads(u => u.map(x => x.id === id ? { ...x, ...patch } : x));
    const startedAt = Date.now();

    const tusUpload = new tus.Upload(file, {
      endpoint: '/files/',
      retryDelays: [0, 1000, 3000, 5000, 10000, 20000],
      chunkSize: CHUNK,
      metadata: meta,
      onError: (err) => upd({ status: 'error', err: String(err.message || err) }),
      onProgress: (sent, total) => {
        const elapsed = (Date.now() - startedAt) / 1000;
        const speed = elapsed > 0 ? sent / elapsed : 0;
        const eta = speed > 0 ? (total - sent) / speed : Infinity;
        upd({ progress: total ? sent / total : 0, sent, speed, eta });
      },
      onSuccess: async () => {
        const tusId = tusUpload.url.split('/').filter(Boolean).pop();
        try {
          const r = await fetch('/finalize/' + encodeURIComponent(tusId), { method: 'POST' });
          if (!r.ok) throw new Error('finalize HTTP ' + r.status);
          const data = await r.json();
          upd({ progress: 1, finishing: true });
          markFresh(data.key);
          await loadFiles();
          setTimeout(() => {
            setUploads(u => u.filter(x => x.id !== id));
          }, 220);
          const targetUrl = data.url_named || data.url;
          let copied = false;
          try {
            await navigator.clipboard.writeText(targetUrl);
            copied = true;
          } catch (_) {}
          const verb = replaceKey ? `Révision r${data.rev} publiée` : 'Partage prêt';
          showToast(
            `${verb} · ${data.name}${copied ? ' (lien copié)' : ''}`,
            copied ? '' : targetUrl,
          );
        } catch (e) {
          upd({ status: 'error', err: String(e.message || e) });
        }
      },
    });

    setUploads(u => [{
      id,
      name: file.name,
      size: file.size,
      replaceKey,
      progress: 0,
      sent: 0,
      speed: 0,
      eta: Infinity,
      paused: false,
      finishing: false,
      status: 'uploading',
      err: null,
      tusUpload,
    }, ...u]);

    if (!replaceKey && password) setPassword('');
    tusUpload.start();
  };

  const togglePause = (item) => {
    if (item.paused) {
      item.tusUpload.start();
      setUploads(u => u.map(x => x.id === item.id ? { ...x, paused: false } : x));
    } else {
      item.tusUpload.abort();
      setUploads(u => u.map(x => x.id === item.id ? { ...x, paused: true } : x));
    }
  };

  const cancelUpload = (item) => {
    item.tusUpload.abort(true).catch(() => {});
    setUploads(u => u.filter(x => x.id !== item.id));
  };

  const deleteShare = async (key, name) => {
    try {
      const r = await fetch('/api/' + encodeURIComponent(key), { method: 'DELETE' });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      setFiles(fs => fs.filter(f => f.key !== key));
      if (expandedKey === key) setExpandedKey('');
      showToast('Partage supprimé · ' + name);
    } catch (_) {
      showToast('Échec de la suppression');
    }
  };

  const patchShare = async (key, payload) => {
    const r = await fetch('/api/' + encodeURIComponent(key), {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!r.ok) {
      const txt = await r.text();
      throw new Error(txt.trim() || 'HTTP ' + r.status);
    }
    const updated = await r.json();
    setFiles(fs => fs.map(f => (f.key === key ? { ...f, ...updated } : f)));
    showToast('Paramètres enregistrés');
  };

  const pickRevisionFile = (key) => {
    replaceTargetRef.current = key;
    if (replaceInputRef.current) replaceInputRef.current.click();
  };

  if (authMode === 'loading') return null;

  if (authMode === 'no-token') {
    return html`
      <${Topbar}
        onTheme=${toggleTheme}
        authed=${false}
        version=${version} />
      <${AuthScreen}
        draft=${draftToken}
        onChangeDraft=${v => { setDraftToken(v); if (authState === 'bad') setAuthState('idle'); }}
        onSubmit=${submitToken}
        state=${authState}
        methods=${authMethods}
        loginError=${LOGIN_ERRORS[loginError] || (loginError ? LOGIN_ERRORS.failed : '')} />
      <footer class="footer">
        <div class="footer-inner">
          <span>tmp/share · build <code class="mono">${version || 'dev'}</code></span>
        </div>
      </footer>
    `;
  }

  const q = searchQuery.trim().toLowerCase();
  const scopedFiles = files.filter(f => (!isAdmin || showAll || f.mine));
  const filteredFiles = scopedFiles.filter(f => {
    if (q && !f.name.toLowerCase().includes(q) && !f.key.toLowerCase().includes(q)) return false;
    const isSite = f.unpack || (f.content_type && f.content_type.startsWith('text/html'));
    if (kindFilter === 'site' && !isSite) return false;
    if (kindFilter === 'feedback' && !(f.slot_count > 0 || f.channel === 'rw')) return false;
    return true;
  });

  const origin = location.origin;
  const expiryPresets = buildExpiryPresets(maxExpires);
  const shellSnippet = buildShellSnippet(origin, defaultExpires, expiryPresets);

  return html`
    <${Topbar}
      onTheme=${toggleTheme}
      authed=${true}
      user=${user}
      isAdmin=${isAdmin}
      cliOpen=${cliOpen}
      onToggleCli=${() => setCliOpen(o => !o)}
      onLogout=${logout}
      version=${version} />

    <input type="file" hidden ref=${replaceInputRef}
      onChange=${ev => {
        const f = ev.target.files && ev.target.files[0];
        const key = replaceTargetRef.current;
        if (f && key) startUpload(f, key);
        ev.target.value = '';
      }} />

    <main class="shell">
      ${cliOpen && html`
        <section class="cli-drawer" aria-label="Commandes CLI">
          <div class="cli-drawer-head">
            <h2>Fonctions shell (<code>~/.bashrc</code> / <code>~/.zshrc</code>) & CLI</h2>
            <button type="button" class="shell-btn" onClick=${() => setCliOpen(false)}>Fermer</button>
          </div>
          <div class="cli-block" style="margin-bottom:12px;">
            <div class="cli-block-head">
              <span>Fonctions <code>tmpshare</code>, <code>tmpshare-rev</code>, <code>tmpshare-set</code> et <code>tmpshare-rm</code> (<code>.zip</code> décompressé par défaut, choix de rétention si omise)</span>
              <button type="button" class="shell-btn"
                onClick=${() => copyText(shellSnippet, 'Snippet shell copié')}>Copier le snippet</button>
            </div>
            <pre style="max-height:220px;overflow-y:auto;">${shellSnippet}</pre>
          </div>
          <div class="cli-grid">
            <div class="cli-block">
              <div class="cli-block-head">
                <span>Publier un fichier ou un site .zip</span>
                <button type="button" class="shell-btn"
                  onClick=${() => copyText('tmpshare -w --public doc.zip 14d', 'Commande copiée')}>Copier</button>
              </div>
              <pre>${'tmpshare doc.zip\ntmpshare -w --public doc.zip 14d\ntmpshare -r archive.zip 24h'}</pre>
            </div>
            <div class="cli-block">
              <div class="cli-block-head">
                <span>Pousser une révision sur la même clé</span>
                <button type="button" class="shell-btn"
                  onClick=${() => copyText('tmpshare-rev <key> doc.zip', 'Commande copiée')}>Copier</button>
              </div>
              <pre>${'tmpshare-rev <key> doc.zip\ntmpshare-rev -r <key> archive.zip'}</pre>
            </div>
            <div class="cli-block">
              <div class="cli-block-head">
                <span>Modifier accès, mot de passe, bail ou supprimer</span>
                <button type="button" class="shell-btn"
                  onClick=${() => copyText('tmpshare-set <key> -e 14d -p secret --public', 'Commande copiée')}>Copier</button>
              </div>
              <pre>${'tmpshare-set <key> -e 14d -p secret --public\ntmpshare-rm <key>'}</pre>
            </div>
          </div>
        </section>
      `}

      <section class="composer" aria-label="Nouveau partage">
        <div class=${'dropzone' + (dragOver ? ' is-over' : '')}
             tabIndex="0"
             role="button"
             onClick=${() => fileInputRef.current && fileInputRef.current.click()}
             onKeyDown=${e => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), fileInputRef.current.click())}
             onDragOver=${e => { e.preventDefault(); setDragOver(true); }}
             onDragLeave=${() => setDragOver(false)}
             onDrop=${e => {
               e.preventDefault();
               setDragOver(false);
               [...(e.dataTransfer.files || [])].forEach(f => startUpload(f));
             }}>
          <input type="file" multiple ref=${fileInputRef}
            onChange=${ev => {
              [...(ev.target.files || [])].forEach(f => startUpload(f));
              ev.target.value = '';
            }} />
          <div class="dropzone-badge"><${Icon} name="upload" large /></div>
          <div class="dropzone-copy">
            <p class="dropzone-title">Déposez un fichier ou une archive, ou cliquez pour parcourir</p>
            <p class="dropzone-hint">Reprise sur coupure (tus) · Glissez sur une ligne existante pour publier une révision</p>
          </div>
        </div>

        <div class="composer-settings">
          <div class="setting-row">
            <span class="setting-label">Expiration</span>
            <div class="expiry-controls">
              <div class="segmented" role="group" aria-label="Durée d'expiration">
                ${expiryPresets.map(p => html`
                  <button type="button" class=${expires === p ? 'is-active' : ''} onClick=${() => setExpires(p)}>
                    ${p.replace('d', ' j').replace('h', ' h').replace('m', ' min')}
                  </button>
                `)}
              </div>
              <input type="text" class="input input-sm expiry-custom"
                value=${expires}
                placeholder="7d"
                aria-label="Durée personnalisée"
                onInput=${e => setExpires(e.target.value)} />
            </div>
          </div>

          <div class="setting-row">
            <label class="setting-label" for="composer-vis">Accès</label>
            <div class="access-pair">
              <select id="composer-vis" class="select select-sm" value=${visibility} onChange=${e => setVisibility(e.target.value)}>
                ${VISIBILITIES.map(([v, label]) => html`<option value=${v}>${label}</option>`)}
              </select>
              <input type="password" class="input input-sm mono"
                value=${password}
                onInput=${e => setPassword(e.target.value)}
                placeholder="Mot de passe (optionnel)"
                aria-label="Mot de passe optionnel" />
            </div>
          </div>

          <div class="setting-row">
            <span class="setting-label">Options</span>
            <div class="toggle-checks">
              <label class="check-pill">
                <input type="checkbox" checked=${unpackZip} onChange=${e => setUnpackZip(e.target.checked)} />
                <span>Servir tout <code>.zip</code> en site</span>
              </label>
              <label class="check-pill">
                <input type="checkbox" checked=${channelRW} onChange=${e => setChannelRW(e.target.checked)} />
                <span>Dépôts lecteurs sur le canal</span>
              </label>
            </div>
          </div>
        </div>
      </section>

      ${uploads.length > 0 && html`
        <section class="transfers" aria-label="Transferts en cours">
          ${uploads.map(u => html`
            <div key=${u.id} class=${'transfer-card ' + (u.status === 'error' ? 'is-error' : 'is-uploading') + (u.finishing ? ' is-finishing' : '')}>
              <div class="transfer-top">
                <div class="transfer-title" style=${u.status === 'error' ? 'color:var(--err-fg)' : ''}>
                  <${Icon} name=${u.status === 'error' ? 'alert' : 'rev'} />
                  <span class="name">${u.name}</span>
                  <span class="rev-badge">${u.replaceKey ? 'révision ' + u.replaceKey : 'nouveau partage'}</span>
                </div>
                ${u.status === 'uploading' ? html`
                  <div class="transfer-stats">
                    <span style="color:var(--bm-azure);font-weight:700;">${(u.progress * 100).toFixed(1).replace('.', ',')} %</span>
                    <span>${fmtSize(u.sent)} / ${fmtSize(u.size)}</span>
                    <span>${fmtSpeed(u.speed)}</span>
                    <span>reste ${fmtETA(u.eta)}</span>
                    <button type="button" class="btn btn-secondary btn-sm" onClick=${() => togglePause(u)}>
                      ${u.paused ? 'Reprendre' : 'Pause'}
                    </button>
                    <button type="button" class="btn btn-subtle btn-sm" onClick=${() => cancelUpload(u)}>Annuler</button>
                  </div>
                ` : html`
                  <div class="transfer-stats" style="color:var(--err-fg);">
                    <span>${u.err}</span>
                    <button type="button" class="btn btn-secondary btn-sm"
                      onClick=${() => setUploads(list => list.filter(x => x.id !== u.id))}>Fermer</button>
                  </div>
                `}
              </div>
              ${u.status === 'uploading' && html`
                <div class="progress-track" role="progressbar" aria-valuenow=${Math.round(u.progress * 100)} aria-valuemin="0" aria-valuemax="100">
                  <div class="progress-fill" style=${{ width: (u.progress * 100).toFixed(1) + '%' }}></div>
                </div>
              `}
            </div>
          `)}
        </section>
      `}

      ${filesErr && html`
        <div class="alert-banner" role="alert" style="margin-top:16px;">
          <div class="alert-content">
            <${Icon} name="alert" />
            <span>Impossible de charger la liste des partages (${filesErr}).</span>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" onClick=${loadFiles}>Réessayer</button>
        </div>
      `}

      <div class="section-bar">
        <div class="section-title-group">
          <h1>Partages actifs</h1>
          <span class="count-pill">${filteredFiles.length} partage${filteredFiles.length > 1 ? 's' : ''}</span>
          <span class=${'live-pill' + (sseConnected ? '' : ' is-offline')}>
            <span class="live-dot"></span>
            <span>${sseConnected ? 'SSE DIRECT' : 'HORS LIGNE'}</span>
          </span>
        </div>

        <div class="toolbar-controls">
          <div class="search-box">
            <${Icon} name="search" />
            <input type="search" class="input"
              value=${searchQuery}
              onInput=${e => setSearchQuery(e.target.value)}
              placeholder="Filtrer par nom ou clé…"
              aria-label="Filtrer les partages" />
          </div>

          ${isAdmin && html`
            <div class="segmented" role="group" aria-label="Périmètre propriétaire">
              <button type="button" class=${!showAll ? 'is-active' : ''} onClick=${() => setShowAll(false)}>Mes partages</button>
              <button type="button" class=${showAll ? 'is-active' : ''} onClick=${() => setShowAll(true)}>Tous · ${files.length}</button>
            </div>
          `}

          <div class="segmented" role="group" aria-label="Type de partage">
            <button type="button" class=${kindFilter === 'all' ? 'is-active' : ''} onClick=${() => setKindFilter('all')}>Tous</button>
            <button type="button" class=${kindFilter === 'site' ? 'is-active' : ''} onClick=${() => setKindFilter('site')}>Sites & HTML</button>
            <button type="button" class=${kindFilter === 'feedback' ? 'is-active' : ''} onClick=${() => setKindFilter('feedback')}>Avec retours</button>
          </div>
        </div>
      </div>

      ${files.length === 0 ? html`
        <section class="empty-panel" aria-label="Aucun partage actif">
          <div>
            <h3>Aucun fichier partagé pour le moment</h3>
            <p>Glissez un fichier ou une archive <code>.zip</code> ci-dessus pour obtenir un lien immédiat, ou ajoutez ces fonctions dans votre <code>~/.bashrc</code> ou <code>~/.zshrc</code>.</p>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <button type="button" class="btn btn-primary btn-sm" onClick=${() => fileInputRef.current && fileInputRef.current.click()}>
                Choisir un fichier…
              </button>
              <button type="button" class="btn btn-secondary btn-sm"
                onClick=${() => copyText(shellSnippet, 'Snippet shell copié')}>
                Copier le snippet shell
              </button>
            </div>
          </div>
          <div>
            <pre class="code-snippet" style="max-height:240px;overflow-y:auto;">${shellSnippet}</pre>
          </div>
        </section>
      ` : filteredFiles.length === 0 ? html`
        <section class="shares-panel" style="padding:28px;text-align:center;color:var(--text-muted);">
          Aucun partage ne correspond aux filtres sélectionnés.
        </section>
      ` : html`
        <section class="shares-panel" aria-label="Liste des fichiers partagés">
          <div class="shares-head">
            <div>Partage</div>
            <div>Canal & retours</div>
            <div>Taille</div>
            <div>Bail d'expiration</div>
            <div>Accès & sécurité</div>
            <div style="text-align:right;">Actions</div>
          </div>
          ${filteredFiles.map(f => html`
            <${ShareRow}
              key=${f.key}
              f=${f}
              nowMs=${nowMs}
              origin=${origin}
              showOwner=${isAdmin && showAll}
              isFresh=${!!freshKeys[f.key]}
              isExpanded=${expandedKey === f.key}
              isDropTarget=${dropRowKey === f.key}
              onToggleExpand=${() => setExpandedKey(k => (k === f.key ? '' : f.key))}
              onDragState=${over => setDropRowKey(over ? f.key : '')}
              onDropRevision=${file => { setDropRowKey(''); startUpload(file, f.key); }}
              onPickRevision=${() => pickRevisionFile(f.key)}
              onCopy=${copyText}
              onPatch=${payload => patchShare(f.key, payload)}
              onDelete=${() => deleteShare(f.key, f.name)}
              onSlotsChanged=${loadFiles} />
          `)}
        </section>
      `}
    </main>

    <footer class="footer">
      <div class="footer-inner">
        <span>tmp/share · build <code class="mono">${version || 'dev'}</code></span>
      </div>
    </footer>

    ${toast && html`
      <div class="toast" role="status" aria-live="polite">
        <span>${toast.text}</span>
        ${toast.copyUrl && html`
          <button type="button" class="shell-btn" onClick=${() => copyText(toast.copyUrl, 'Lien copié')}>
            Copier le lien
          </button>
        `}
      </div>
    `}
  `;
}

function CopyButton({ text, label = 'Copier', toastLabel, className = 'btn btn-secondary btn-sm', onCopy }) {
  const [copied, setCopied] = useState(false);
  const click = async () => {
    const ok = await onCopy(text, toastLabel || 'Copié dans le presse-papiers');
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1300);
    }
  };
  return html`
    <button type="button" class=${className + (copied ? ' is-copied' : '')} onClick=${click}>
      ${copied ? '✓ Copié' : label}
    </button>
  `;
}

function ShareRow({
  f, nowMs, origin, showOwner, isFresh, isExpanded, isDropTarget,
  onToggleExpand, onDragState, onDropRevision, onPickRevision, onCopy, onPatch, onDelete, onSlotsChanged,
}) {
  const [confirmDel, setConfirmDel] = useState(false);
  const [polVis, setPolVis] = useState(f.visibility);
  const [polCh, setPolCh] = useState(f.channel || 'ro');
  const [polExp, setPolExp] = useState('');
  const [polPwd, setPolPwd] = useState('');
  const [saving, setSaving] = useState(false);
  const [chanData, setChanData] = useState(null);
  const [previewSlot, setPreviewSlot] = useState(null);

  useEffect(() => {
    setPolVis(f.visibility);
    setPolCh(f.channel || 'ro');
  }, [f.visibility, f.channel]);

  const loadChannelDetails = async () => {
    try {
      const r = await fetch(`/ch/${encodeURIComponent(f.key)}`);
      if (r.ok) setChanData(await r.json());
    } catch (_) {}
  };

  useEffect(() => {
    if (isExpanded) loadChannelDetails();
  }, [isExpanded, f.rev, f.data_rev]);

  const savePolicy = async () => {
    setSaving(true);
    try {
      const payload = {
        visibility: polVis,
        channel: polCh,
      };
      if (polExp.trim()) payload.expires = polExp.trim();
      if (polPwd.trim()) payload.password = polPwd.trim();
      await onPatch(payload);
      setPolPwd('');
      setPolExp('');
    } catch (e) {
      alert(e.message || 'Erreur');
    } finally {
      setSaving(false);
    }
  };

  const clearPassword = async () => {
    setSaving(true);
    try {
      await onPatch({ password: '' });
    } finally {
      setSaving(false);
    }
  };

  const openSlotPreview = async (slot) => {
    try {
      const r = await fetch(`/ch/${encodeURIComponent(f.key)}/data/${encodeURIComponent(slot)}`);
      if (!r.ok) return;
      const text = await r.text();
      setPreviewSlot({ slot, text: text.slice(0, 4000) });
    } catch (_) {}
  };

  const removeSlot = async (slot) => {
    await fetch(`/ch/${encodeURIComponent(f.key)}/data/${encodeURIComponent(slot)}`, { method: 'DELETE' });
    setPreviewSlot(null);
    loadChannelDetails();
    onSlotsChanged();
  };

  const ct = f.content_type || '';
  const isSite = f.unpack || ct.startsWith('text/html');
  const iconName = f.unpack ? 'folder' : ct.startsWith('text/html') ? 'doc' : ct.startsWith('image/') ? 'image' : 'file';
  const lease = computeLease(f, nowMs);
  const namedUrl = f.url_named || f.url;
  const slotsMap = (chanData && chanData.data) || {};
  const slotNames = Object.keys(slotsMap).sort();

  const cls = [
    'share-entry',
    isFresh ? 'is-fresh' : '',
    isExpanded ? 'is-expanded' : '',
    isDropTarget ? 'is-drop-target' : '',
  ].filter(Boolean).join(' ');

  return html`
    <article class=${cls}
      onDragOver=${e => { e.preventDefault(); onDragState(true); }}
      onDragLeave=${e => { if (!e.currentTarget.contains(e.relatedTarget)) onDragState(false); }}
      onDrop=${e => {
        e.preventDefault();
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (file) onDropRevision(file);
        else onDragState(false);
      }}>
      <div class="drop-hint-banner">
        <span>Déposer pour publier la révision <strong class="mono">r${(f.rev || 1) + 1}</strong> sur <strong class="mono">${f.key}</strong></span>
        <span class="mono">r${f.rev || 1} → r${(f.rev || 1) + 1}</span>
      </div>

      <div class="share-row">
        <div class="file-cell">
          <div class=${'file-kind' + (isSite ? ' is-site' : '')}><${Icon} name=${iconName} /></div>
          <div class="file-main">
            <div class="file-title-line">
              <a class="file-link" href=${namedUrl} target="_blank" rel="noopener">${f.name}</a>
              <span class=${'rev-badge' + ((f.rev || 1) > 1 ? ' is-updated' : '')}>r${f.rev || 1}</span>
              ${f.unpack && html`<span class="unpack-badge">Site .zip</span>`}
              ${isFresh && html`<span class="fresh-badge">MIS À JOUR</span>`}
            </div>
            <div class="file-sub">
              <span class="key-tag">${f.key}</span>
              <span>·</span>
              <span>${(f.rev || 1) > 1 ? 'mis à jour ' : 'créé '}${fmtRelativePast(f.updated_at || f.created_at)}</span>
              ${showOwner && f.owner_name && html`<span>·</span><span>${f.owner_name}</span>`}
            </div>
          </div>
        </div>

        <div>
          <button type="button"
            class=${'channel-pill' + (f.slot_count > 0 ? ' has-data' : '')}
            onClick=${onToggleExpand}>
            ${f.slot_count > 0 ? html`
              <${Icon} name="chat" />
              <span>${f.slot_count === 1 ? `${f.primary_slot} · r${f.data_rev}` : `${f.slot_count} fichiers · r${f.data_rev}`}</span>
            ` : html`
              <span>${f.channel === 'rw' ? 'Dépôts actifs' : 'Lecture seule'}</span>
            `}
          </button>
        </div>

        <div class="meta-cell mono">${fmtSize(f.size)}</div>

        <div class="lease-cell" onClick=${onToggleExpand} title="Cliquer pour modifier l'expiration">
          <div class=${'lease-top ' + lease.state}>
            <span>${lease.label}</span>
            <span class="sub">${fmtShortDate(f.expires_at).slice(0, 5)}</span>
          </div>
          <div class="lease-bar">
            <div class=${'lease-fill ' + lease.state} style=${{ width: lease.ratio + '%' }}></div>
          </div>
        </div>

        <div>
          <button type="button" class="access-btn" onClick=${onToggleExpand} title="Modifier la visibilité ou le mot de passe">
            <span class="access-btn-main">
              ${f.password_protected && html`<span class="lock-tag" title="Protégé par mot de passe"><${Icon} name="lock" /></span>`}
              <span>${VISIBILITY_LABEL[f.visibility] || f.visibility}</span>
            </span>
            <${Icon} name="chev" />
          </button>
        </div>

        <div class="row-actions">
          ${confirmDel ? html`
            <span class="confirm-group">
              <button type="button" class="btn btn-danger-solid btn-sm" onClick=${onDelete}>Confirmer</button>
              <button type="button" class="btn btn-secondary btn-sm" onClick=${() => setConfirmDel(false)}>Annuler</button>
            </span>
          ` : html`
            <${CopyButton} text=${namedUrl} toastLabel=${'Lien copié · ' + f.name} onCopy=${onCopy} />
            <button type="button" class="btn btn-secondary btn-sm btn-icon" onClick=${onPickRevision}
              title="Publier une nouvelle révision" aria-label="Publier une nouvelle révision">
              <${Icon} name="rev" />
            </button>
            <button type="button" class="btn btn-subtle btn-sm btn-icon" onClick=${onToggleExpand}
              title="Accès, bail et canal" aria-label="Accès, bail et canal">
              <${Icon} name="sliders" />
            </button>
            <button type="button" class="btn btn-danger-outline btn-sm btn-icon" onClick=${() => setConfirmDel(true)}
              title="Supprimer" aria-label="Supprimer">
              <${Icon} name="trash" />
            </button>
          `}
        </div>
      </div>

      ${isExpanded && html`
        <div class="share-drawer">
          <div class="drawer-grid-3">
            <div class="drawer-card">
              <h3 class="drawer-card-title"><${Icon} name="lock" /><span>Accès, mot de passe & bail</span></h3>
              <div class="policy-form">
                <div class="policy-field">
                  <label>Visibilité</label>
                  <select class="select select-sm" value=${polVis} onChange=${e => setPolVis(e.target.value)}>
                    ${VISIBILITIES.map(([v, label]) => html`<option value=${v}>${label}</option>`)}
                  </select>
                </div>

                <div class="policy-field">
                  <span class="policy-label">
                    <span>Mot de passe</span>
                    <span class=${'pwd-status' + (f.password_protected ? '' : ' is-none')}>
                      ${f.password_protected ? 'Mot de passe actif' : 'Aucun mot de passe'}
                    </span>
                  </span>
                  <div class="field-row">
                    <input type="password" class="input input-sm mono"
                      value=${polPwd}
                      onInput=${e => setPolPwd(e.target.value)}
                      placeholder=${f.password_protected ? 'Nouveau mot de passe…' : 'Définir un mot de passe…'} />
                    ${f.password_protected && html`
                      <button type="button" class="btn btn-secondary btn-sm" disabled=${saving} onClick=${clearPassword}>
                        Retirer
                      </button>
                    `}
                  </div>
                </div>

                <div class="policy-field">
                  <span class="policy-label">
                    <span>Prolonger / fixer l'expiration</span>
                    <span class="mono" style="font-weight:400;">${fmtShortDate(f.expires_at)}</span>
                  </span>
                  <div class="expiry-controls">
                    <div class="segmented">
                      ${['24h', '7d', '30d'].map(p => html`
                        <button type="button" class=${polExp === p ? 'is-active' : ''} onClick=${() => setPolExp(p)}>
                          ${p.replace('d', ' j').replace('h', ' h')}
                        </button>
                      `)}
                    </div>
                    <input type="text" class="input input-sm expiry-custom"
                      value=${polExp}
                      onInput=${e => setPolExp(e.target.value)}
                      placeholder="ex. 48h" />
                  </div>
                </div>

                <div class="policy-field">
                  <label>Écriture sur <code>/ch/${f.key}/data/…</code></label>
                  <select class="select select-sm" value=${polCh} onChange=${e => setPolCh(e.target.value)}>
                    <option value="rw">Lecteurs autorisés (comments.yaml…)</option>
                    <option value="ro">Propriétaire et admins uniquement</option>
                  </select>
                </div>

                <div style="display:flex;justify-content:flex-end;">
                  <button type="button" class="btn btn-azure btn-sm" disabled=${saving} onClick=${savePolicy}>
                    Enregistrer
                  </button>
                </div>
              </div>
            </div>

            <div class="drawer-card">
              <div class="drawer-card-head">
                <h3 class="drawer-card-title"><${Icon} name="link" /><span>Adresses stables & CLI</span></h3>
                <button type="button" class="btn btn-primary btn-sm" onClick=${onPickRevision}>
                  <${Icon} name="rev" /><span>Publier r${(f.rev || 1) + 1}</span>
                </button>
              </div>
              <div class="url-list">
                <div class="url-line">
                  <span class="url-kind">${f.unpack ? 'Site web' : 'Lien nommé'}</span>
                  <div class="url-box">${namedUrl}</div>
                  <${CopyButton} text=${namedUrl} onCopy=${onCopy} />
                </div>
                <div class="url-line">
                  <span class="url-kind">Lien court</span>
                  <div class="url-box">${f.url}</div>
                  <${CopyButton} text=${f.url} onCopy=${onCopy} />
                </div>
                ${f.unpack && html`
                  <div class="url-line">
                    <span class="url-kind">Archive .zip</span>
                    <div class="url-box">${origin}/${f.key}?download=1</div>
                    <${CopyButton} text=${`${origin}/${f.key}?download=1`} onCopy=${onCopy} />
                  </div>
                `}
                <div class="url-line">
                  <span class="url-kind">Flux SSE</span>
                  <div class="url-box">${f.channel_url}/events</div>
                  <${CopyButton} text=${`${f.channel_url}/events`} onCopy=${onCopy} />
                </div>
              </div>
              <div style="display:flex;align-items:center;justify-content:space-between;margin-top:2px;">
                <span style="font-size:0.72rem;font-weight:600;color:var(--text-secondary);">Mettre à jour sur place</span>
                <${CopyButton}
                  text=${`curl -T "${f.name}" -H "X-Auth-Token: $TMPSHARE_TOKEN" "${origin}/u/${f.key}/${f.name}"`}
                  onCopy=${onCopy} />
              </div>
              <pre class="code-snippet">${`curl -T "${f.name}" -H "X-Auth-Token: $TMPSHARE_TOKEN" \\\n  "${origin}/u/${f.key}/${f.name}"`}</pre>
            </div>

            <div class="drawer-card">
              <div class="drawer-card-head">
                <h3 class="drawer-card-title"><${Icon} name="chat" /><span>Données du canal (<code>r${f.data_rev || 0}</code>)</span></h3>
              </div>

              ${slotNames.length === 0 ? html`
                <div style="font-size:0.76rem;color:var(--text-muted);line-height:1.5;">
                  Aucun fichier compagnon déposé sur <code>/ch/${f.key}/data/</code>.
                </div>
              ` : html`
                <div class="slot-list">
                  ${slotNames.map(slot => html`
                    <div key=${slot} class="slot-item">
                      <div class="slot-head">
                        <div class="slot-meta">
                          <strong class="mono">${slot}</strong>
                          <span class="mono" style="color:var(--text-muted);">${fmtSize(slotsMap[slot].size)}</span>
                        </div>
                        <div style="display:flex;gap:4px;">
                          <button type="button" class="btn btn-secondary btn-sm" onClick=${() => openSlotPreview(slot)}>Voir</button>
                          <a class="btn btn-secondary btn-sm" href=${`/ch/${encodeURIComponent(f.key)}/data/${encodeURIComponent(slot)}`} download=${slot}>Télécharger</a>
                          <button type="button" class="btn btn-danger-outline btn-sm btn-icon" title="Supprimer" onClick=${() => removeSlot(slot)}>
                            <${Icon} name="trash" />
                          </button>
                        </div>
                      </div>
                      ${previewSlot && previewSlot.slot === slot && html`
                        <pre class="code-snippet">${previewSlot.text}</pre>
                      `}
                    </div>
                  `)}
                </div>
              `}

              <div style="display:flex;align-items:center;justify-content:space-between;margin-top:auto;">
                <span style="font-size:0.72rem;font-weight:600;color:var(--text-secondary);">Attendre un dépôt (<code>?wait_data=${f.data_rev || 0}</code>)</span>
                <${CopyButton}
                  text=${`curl -sf "${f.channel_url}?wait_data=${f.data_rev || 0}"`}
                  onCopy=${onCopy} />
              </div>
              <pre class="code-snippet">${`curl -sf "${f.channel_url}?wait_data=${f.data_rev || 0}"`}</pre>
            </div>
          </div>
        </div>
      `}
    </article>
  `;
}

function AuthScreen({ draft, onChangeDraft, onSubmit, state, methods, loginError }) {
  const checking = state === 'checking';
  const hasOidc = methods.includes('oidc');
  const hasToken = methods.includes('token') || methods.length === 0;

  return html`
    <main class="auth-shell">
      <section class="auth-panel" aria-labelledby="auth-title">
        <div class="auth-header">
          <span class="auth-wordmark">tmp/share · authentification</span>
          <h1 id="auth-title">Ouvrir une session</h1>
          <p>Publiez des fichiers, des archives web et leurs révisions successives.</p>
        </div>

        ${loginError && html`
          <div class="alert-banner" role="alert">
            <div class="alert-content">
              <${Icon} name="alert" />
              <span>${loginError}</span>
            </div>
          </div>
        `}

        ${hasOidc && html`
          <div class="field-group">
            <span class="field-label">Compte de l'organisation</span>
            <a class="btn btn-primary" style="height:36px;width:100%;" href="/oidc/login">
              <${Icon} name="lock" />
              <span>Continuer avec le SSO</span>
            </a>
          </div>
        `}

        ${hasOidc && hasToken && html`<div class="auth-divider">ou avec un jeton d'administration</div>`}

        ${hasToken && html`
          <form class="field-group" onSubmit=${e => { e.preventDefault(); if (!checking) onSubmit(); }}>
            <label class="field-label" for="token-input">Jeton d'accès</label>
            <div class="field-row">
              <input id="token-input" type="password" class="input mono"
                autoFocus=${!hasOidc}
                value=${draft}
                onInput=${e => onChangeDraft(e.target.value)}
                placeholder="UPLOAD_TOKEN"
                disabled=${checking}
                autocomplete="current-password" />
              <button type="submit" class="btn btn-secondary" disabled=${checking || !draft.trim()}>
                ${checking ? 'Vérification…' : 'Valider'}
              </button>
            </div>
            ${state === 'bad' && html`
              <div class="alert-banner" role="alert" style="margin-top:6px;margin-bottom:0;">
                <div class="alert-content">
                  <${Icon} name="alert" />
                  <span>Jeton refusé par le serveur.</span>
                </div>
              </div>
            `}
          </form>
        `}

        <div class="auth-footnote">
          La validation du jeton émet un cookie de session <code>HttpOnly</code> ; aucun secret n'est conservé dans <code>localStorage</code>.
        </div>
      </section>
    </main>
  `;
}

render(html`<${App} />`, document.getElementById('root'));
