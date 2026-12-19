// FreeTier Audit: all analysis runs in the browser. Nothing is uploaded.
{
const D = window.FTA_DATA;
const C = window.FTA_CONFIG || {};
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = n => Math.round(n).toLocaleString('en-US');
const money = n => '$' + (n >= 100 ? fmt(n) : n.toFixed(2));
const pct = (a, b) => (b ? (100 * a / b) : 0).toFixed(1).replace(/\.0$/, '') + '%';
const HOUR = 3600e3, DAY = 24 * HOUR;

// ---------------- IP parsing and reference lists ----------------
function parseIP(raw) {
  let s = String(raw ?? '').trim().split(/[,\s]/)[0];
  if (!s) return null;
  if (s[0] === '[') s = s.slice(1, s.indexOf(']'));
  const m4 = s.match(/^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?$/i);
  if (m4) {
    const o = m4.slice(1).map(Number);
    if (o.some(v => v > 255)) return null;
    const n = ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3];
    const priv = o[0] === 10 || o[0] === 127 || o[0] === 0 || (o[0] === 172 && o[1] >= 16 && o[1] < 32) ||
      (o[0] === 192 && o[1] === 168) || (o[0] === 169 && o[1] === 254) || (o[0] === 100 && o[1] >= 64 && o[1] < 128);
    return { v: 4, n, key: o.join('.'), net: o.slice(0, 3).join('.') + '.0/24', priv };
  }
  s = s.split('%')[0].toLowerCase();
  if (!s.includes(':')) return null;
  const e4 = s.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (e4) {
    const o = e4.slice(1).map(Number);
    s = s.slice(0, e4.index) + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const parts = s.split('::');
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  let g = head;
  if (parts.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    g = [...head, ...Array(fill).fill('0'), ...tail];
  }
  if (g.length !== 8 || g.some(x => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  g = g.map(x => parseInt(x, 16));
  let n = 0n;
  for (const x of g) n = (n << 16n) | BigInt(x);
  const h = g.map(x => x.toString(16));
  const priv = n === 1n || (g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80;
  return { v: 6, n, key: h.join(':'), net: h.slice(0, 4).join(':') + '::/64', priv };
}

const disposable = new Set(D.disposable);
const torKeys = new Set(D.tor.map(x => parseIP(x)?.key).filter(Boolean));
const dc4 = D.dc4, n4 = dc4.length / 3;
const dc6 = [];
for (let i = 0; i < D.dc6.length; i += 3) dc6.push([BigInt('0x' + D.dc6[i]), BigInt('0x' + D.dc6[i + 1]), D.dc6[i + 2]]);

function dcLabel(ip) {
  if (ip.v === 4) {
    let lo = 0, hi = n4 - 1;
    while (lo <= hi) {
      const m = (lo + hi) >> 1;
      if (ip.n < dc4[3 * m]) hi = m - 1;
      else if (ip.n > dc4[3 * m + 1]) lo = m + 1;
      else return D.dcLabels[dc4[3 * m + 2]];
    }
    return null;
  }
  let lo = 0, hi = dc6.length - 1;
  while (lo <= hi) {
    const m = (lo + hi) >> 1;
    if (ip.n < dc6[m][0]) hi = m - 1;
    else if (ip.n > dc6[m][1]) lo = m + 1;
    else return D.dcLabels[dc6[m][2]];
  }
  return null;
}

function isDisposable(domain) {
  let d = domain;
  while (d.includes('.')) {
    if (disposable.has(d)) return true;
    d = d.slice(d.indexOf('.') + 1);
  }
  return false;
}

// ---------------- field parsing ----------------
function parseEmail(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  const at = s.lastIndexOf('@');
  if (at < 1 || at === s.length - 1) return null;
  const local = s.slice(0, at);
  let domain = s.slice(at + 1).replace(/\.$/, '');
  if (domain === 'googlemail.com') domain = 'gmail.com';
  const base = local.split('+')[0];
  const gmail = domain === 'gmail.com';
  const canon = (gmail ? base.replace(/\./g, '') : base) + '@' + domain;
  let stem = null;
  if (/\d$/.test(base)) {
    const st = base.replace(/[\d._-]+$/, '');
    const letters = st.replace(/[^a-z]/g, '');
    if (letters.length >= 4) stem = (gmail ? st.replace(/\./g, '') : st) + '@' + domain;
  }
  return { raw: s, local, domain, base, canon, stem, plus: local.includes('+') };
}

function randomLooking(base) {
  const L = base.replace(/[^a-z]/g, '');
  if (L.length < 6) return false;
  let run = 0, max = 0, v = 0;
  for (const ch of L) {
    if ('aeiouy'.includes(ch)) { v++; run = 0; } else if (++run > max) max = run;
  }
  return max >= 5 || v / L.length < 0.18;
}

function parseTime(raw) {
  let s = String(raw ?? '').trim();
  if (!s) return NaN;
  if (/^\d{10}(\.\d+)?$/.test(s)) return parseFloat(s) * 1000;
  if (/^\d{13}$/.test(s)) return +s;
  if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(s)) {
    s = s.replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1').replace(/ ?([+-]\d{2})(\d{2})$/, '$1:$2').replace(/ ?([+-]\d{2})$/, '$1:00');
    if (!/(z|[+-]\d{2}:\d{2})$/i.test(s)) s += 'Z';
  }
  return Date.parse(s);
}

const BOT_UA = /headless|phantomjs|python-requests|python-urllib|aiohttp|httpx|curl\/|wget|go-http-client|node-fetch|undici|axios\/|okhttp|java\/|libwww|scrapy|puppeteer|playwright|selenium|webdriver|\bbot\b|spider|crawler/i;
const FREE_PLAN = /^(|free|free[ _-]?tier|freemium|trial|trialing|none|null|n\/a|0|false|no|inactive|canceled|cancelled|expired|unpaid)$/i;

function parseCSV(text) {
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const nl = text.indexOf('\n');
  const first = nl < 0 ? text : text.slice(0, nl);
  const delim = [',', ';', '\t', '|'].map(d => [d, first.split(d).length]).sort((a, b) => b[1] - a[1])[0][0];
  const rows = [];
  let row = [], field = '', q = false, start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += text.slice(start, i + 1); start = i + 2; i++; }
        else { field += text.slice(start, i); q = false; start = i + 1; }
      }
    } else if (c === '"' && field === '' && start === i) { q = true; start = i + 1; }
    else if (c === delim || c === '\n' || c === '\r') {
      row.push(field + text.slice(start, i));
      field = '';
      if (c !== delim) {
        if (c === '\r' && text[i + 1] === '\n') i++;
        rows.push(row);
        row = [];
      }
      start = i + 1;
    }
  }
  if (start < text.length || field || row.length) { row.push(field + text.slice(start)); rows.push(row); }
  return rows.filter(r => r.length > 1 || r[0].trim() !== '');
}

// ---------------- column mapping ----------------
const ROLES = [
  { k: 'email', label: 'Email', exact: /^(e?mail|emailaddress|useremail|login)$/, has: ['email'] },
  { k: 'created', label: 'Signup time', exact: /^(createdat|created|createdon|signupdate|signedupat|signupat|registeredat|registered|joinedat|joined|date|timestamp|insertedat)$/, has: ['created', 'signup', 'registered', 'joined'] },
  { k: 'ip', label: 'Signup IP', exact: /^(ip|ipaddress|signupip|lastip|lastsigninip|remoteaddr|clientip|ipv4|registrationip|createdip)$/, has: ['ipaddr', 'ip'] },
  { k: 'ua', label: 'User agent', exact: /^(useragent|ua|signupuseragent)$/, has: ['agent'] },
  { k: 'device', label: 'Device / fingerprint ID', exact: /^(deviceid|device|fingerprint|fingerprintid|visitorid|browserid)$/, has: ['fingerprint', 'device', 'visitor'] },
  { k: 'usage', label: 'Usage (credits, tokens, generations)', exact: /^(creditsused|credits|usage|tokensused|tokens|generations|requests|apicalls|units|cost|spend|costusd|spendusd|imagesgenerated|messages|runs|minutes)$/, has: ['credit', 'usage', 'token', 'generation', 'spend', 'cost'] },
  { k: 'plan', label: 'Plan / paid status', exact: /^(plan|ispaid|paid|subscription|tier|subscriptionstatus|planname|ispro)$/, has: ['plan', 'paid', 'subscription', 'tier'] },
  { k: 'id', label: 'User ID', exact: /^(id|userid|uid|accountid)$/, has: ['userid', 'uid'] },
];
const norm = h => String(h).toLowerCase().replace(/[^a-z0-9]/g, '');

function detect(headers) {
  const n = headers.map(norm), map = {}, taken = new Set();
  for (const r of ROLES) {
    let i = n.findIndex((h, j) => !taken.has(j) && r.exact.test(h));
    if (i < 0) i = n.findIndex((h, j) => !taken.has(j) && r.has.some(x => r.k === 'ip' ? (h === x || h.endsWith(x) || h.startsWith(x + 'addr')) : h.includes(x)));
    map[r.k] = i;
    if (i >= 0) taken.add(i);
  }
  return map;
}

// ---------------- analysis ----------------
const SIG = {
  disposable: { label: 'Disposable email domain', w: 60 },
  inbox: { label: 'Shared inbox (dot / plus aliases)', w: 60 },
  device: { label: 'Shared device ID', w: 60 },
  tor: { label: 'Tor exit node', w: 45 },
  bot: { label: 'Automation user agent', w: 40 },
  dc: { label: 'Datacenter / cloud IP', w: 35 },
  series: { label: 'Sequential username series', w: 35 },
  ip: { label: '3+ accounts on one IP', w: 25 },
  subnet: { label: 'Signup burst from one subnet', w: 20 },
  spike: { label: 'Created in an abnormal signup spike', w: 10 },
  plus: { label: 'Plus-alias address', w: 10 },
  random: { label: 'Random-looking username', w: 10 },
  cap: { label: 'Maxed the free quota', w: 10 },
};

function groupBy(list, key) {
  const m = new Map();
  for (const a of list) {
    const k = key(a);
    if (k == null) continue;
    let g = m.get(k);
    if (!g) m.set(k, g = []);
    g.push(a);
  }
  return m;
}

// members of g that have >= need members (incl. self) within +-win ms
function dense(g, need, win) {
  const s = g.filter(a => !isNaN(a.t)).sort((a, b) => a.t - b.t);
  const out = new Set();
  let lo = 0, hi = 0;
  for (let i = 0; i < s.length; i++) {
    while (s[i].t - s[lo].t > win) lo++;
    if (hi < i) hi = i;
    while (hi + 1 < s.length && s[hi + 1].t - s[i].t <= win) hi++;
    if (hi - lo + 1 >= need) out.add(s[i]);
  }
  return out;
}

function poissonTail(k, lam) {
  let term = Math.exp(-lam), cdf = 0;
  for (let i = 0; i < k; i++) { cdf += term; term *= lam / (i + 1); }
  return Math.max(0, 1 - cdf);
}

function analyze(rows, map, unitCost) {
  const col = (r, k) => map[k] >= 0 ? (r[map[k]] ?? '') : '';
  const A = rows.map((r, i) => {
    const e = parseEmail(col(r, 'email'));
    const ip = parseIP(col(r, 'ip'));
    const plan = col(r, 'plan');
    return {
      i, id: col(r, 'id') || String(i + 1), email: e ? e.raw : String(col(r, 'email')), e, ip,
      t: parseTime(col(r, 'created')), ua: String(col(r, 'ua')), device: String(col(r, 'device')).trim(),
      usage: parseFloat(String(col(r, 'usage')).replace(/[$,\s]/g, '')) || 0,
      paid: map.plan >= 0 && !FREE_PLAN.test(String(plan).trim()), sig: [], score: 0,
    };
  });
  const notes = [];
  const flag = (a, k, text, w) => { if (!a.sig.some(s => s.k === k)) a.sig.push({ k, w: w ?? SIG[k].w, text: text || SIG[k].label }); };

  // IP column sanity: internal proxy IPs would make every account look linked
  const withIP = A.filter(a => a.ip);
  const privShare = withIP.length ? withIP.filter(a => a.ip.priv).length / withIP.length : 0;
  const ipOK = privShare < 0.3;
  if (map.ip >= 0 && !ipOK) notes.push('Most IPs in this file are private/internal (proxy or load-balancer addresses), so IP-based checks were skipped. Export the client IP instead.');
  if (map.ip >= 0 && withIP.length < A.length * 0.5) notes.push(`Only ${pct(withIP.length, A.length)} of rows have a readable IP address.`);
  const pub = a => a.ip && !a.ip.priv && ipOK;

  for (const a of A) {
    if (a.e) {
      if (isDisposable(a.e.domain)) flag(a, 'disposable', `Disposable domain (${a.e.domain})`);
      if (a.e.plus) flag(a, 'plus');
      if (randomLooking(a.e.base)) flag(a, 'random');
    }
    if (pub(a)) {
      if (torKeys.has(a.ip.key)) flag(a, 'tor');
      else { const l = dcLabel(a.ip); if (l) flag(a, 'dc', `Datacenter IP (${l})`); }
    }
    if (a.ua && BOT_UA.test(a.ua)) flag(a, 'bot', `Automation user agent (${a.ua.match(BOT_UA)[0]})`);
  }

  for (const [, g] of groupBy(A, a => a.e?.canon)) {
    const distinct = new Set(g.map(a => a.e.raw)).size;
    if (distinct >= 2) for (const a of g) flag(a, 'inbox', `Same inbox as ${g.length - 1} other account${g.length > 2 ? 's' : ''}`);
  }
  for (const [, g] of groupBy(A, a => a.device || null)) if (g.length >= 2) for (const a of g) flag(a, 'device', `Same device ID as ${g.length - 1} other account${g.length > 2 ? 's' : ''}`);
  for (const [, g] of groupBy(A, a => pub(a) ? a.ip.key : null)) if (g.length >= 3) for (const a of g) flag(a, 'ip', `${g.length} accounts from this IP`, g.length >= 10 ? 40 : 25);

  const hasTime = A.filter(a => !isNaN(a.t)).length > A.length * 0.5;
  for (const [, g] of groupBy(A, a => pub(a) ? a.ip.net : null)) {
    if (g.length < 5) continue;
    const hit = hasTime ? dense(g, 5, DAY) : (g.length >= 8 ? new Set(g) : new Set());
    for (const a of hit) flag(a, 'subnet', `${g.length} signups from ${a.ip.net}`);
  }
  for (const [, g] of groupBy(A, a => a.e?.stem)) {
    if (g.length < 3) continue;
    const hit = hasTime ? dense(g, 3, DAY) : (g.length >= 4 ? new Set(g) : new Set());
    for (const a of hit) flag(a, 'series', `Username series: ${g[0].e.stem.split('@')[0]}1, 2, 3… (${g.length})`);
  }

  // signup spikes: hourly counts vs the usual volume for that hour of day
  if (hasTime) {
    const T = A.filter(a => !isNaN(a.t));
    const buckets = groupBy(T, a => Math.floor(a.t / HOUR));
    const byHod = Array.from({ length: 24 }, () => []);
    const t0 = Math.floor(Math.min(...T.map(a => a.t)) / HOUR), t1 = Math.floor(Math.max(...T.map(a => a.t)) / HOUR);
    if (t1 - t0 < 24 * 400) for (let h = t0; h <= t1; h++) byHod[((h % 24) + 24) % 24].push(buckets.get(h)?.length || 0);
    const lam = byHod.map(v => { if (!v.length) return 0.5; const s = [...v].sort((x, y) => x - y).slice(0, Math.max(1, v.length - 1)); return Math.max(0.5, s.reduce((x, y) => x + y, 0) / s.length); });
    for (const [h, g] of buckets) {
      const l = lam[((h % 24) + 24) % 24];
      if (g.length >= 6 && poissonTail(g.length, l) < 1e-4) for (const a of g) flag(a, 'spike', `${g.length} signups that hour (normally ~${l.toFixed(1)})`);
    }
  }

  // free-quota cap: many free accounts stopping at exactly the same maximum
  let cap = null;
  if (map.usage >= 0) {
    const free = A.filter(a => !a.paid && a.usage > 0);
    const mx = Math.max(0, ...free.map(a => a.usage));
    const at = free.filter(a => a.usage === mx).length;
    if (mx > 0 && at >= Math.max(5, free.length * 0.02)) cap = mx;
  }

  for (const a of A) {
    if (cap != null && !a.paid && a.usage >= cap && a.sig.length) flag(a, 'cap', `Used the full free quota (${fmt(cap)})`);
    let s = a.sig.reduce((x, y) => x + y.w, 0);
    if (a.paid) s -= 40;
    a.score = Math.max(0, Math.min(100, s));
    a.level = a.score >= 60 ? 'high' : a.score >= 30 ? 'medium' : 'low';
    a.sig.sort((x, y) => y.w - x.w);
  }

  // clusters: union accounts linked by inbox, device, IP, username series
  const parent = A.map((_, i) => i);
  const find = i => { while (parent[i] !== i) i = parent[i] = parent[parent[i]]; return i; };
  const union = g => { for (let j = 1; j < g.length; j++) { const x = find(g[0].i), y = find(g[j].i); if (x !== y) parent[y] = x; } };
  const links = [
    ['inbox', a => a.sig.some(s => s.k === 'inbox') ? a.e.canon : null],
    ['device', a => a.sig.some(s => s.k === 'device') ? a.device : null],
    ['ip', a => a.sig.some(s => s.k === 'ip') && a.level !== 'low' ? a.ip.key : null],
    ['series', a => a.sig.some(s => s.k === 'series') ? a.e.stem : null],
    ['subnet', a => a.sig.some(s => s.k === 'subnet') && a.level !== 'low' ? a.ip.net : null],
  ];
  for (const [, key] of links) for (const [, g] of groupBy(A, key)) if (g.length > 1 && g.length < 5000) union(g);
  const clusters = [...groupBy(A, a => find(a.i)).values()]
    .filter(g => g.length >= 3 && g.some(a => a.level !== 'low'))
    .map(g => {
      const reasons = {};
      for (const a of g) for (const s of a.sig) reasons[s.k] = (reasons[s.k] || 0) + 1;
      const ts = g.map(a => a.t).filter(t => !isNaN(t));
      return {
        g, size: g.length, high: g.filter(a => a.level === 'high').length,
        reasons: Object.entries(reasons).sort((x, y) => SIG[y[0]].w * y[1] - SIG[x[0]].w * x[1]).slice(0, 4),
        ips: new Set(g.map(a => a.ip?.key).filter(Boolean)).size,
        usage: g.filter(a => !a.paid).reduce((x, a) => x + a.usage, 0),
        span: ts.length ? Math.max(...ts) - Math.min(...ts) : NaN,
      };
    })
    .sort((x, y) => y.high - x.high || y.size - x.size);

  const free = A.filter(a => !a.paid);
  const risky = free.filter(a => a.level !== 'low');
  const freeUsage = free.reduce((x, a) => x + a.usage, 0);
  const riskyUsage = risky.reduce((x, a) => x + a.usage, 0);
  const ts = A.map(a => a.t).filter(t => !isNaN(t));
  const days = ts.length ? Math.max(1, (Math.max(...ts) - Math.min(...ts)) / DAY) : NaN;
  const sigCount = {};
  for (const a of A) for (const s of a.sig) sigCount[s.k] = (sigCount[s.k] || 0) + 1;
  if (map.email < 0) notes.push('No email column mapped: email checks were skipped.');
  if (map.usage < 0) notes.push('Map a usage column (credits, tokens, generations) to see how much the flagged accounts cost you.');
  if (!hasTime) notes.push('No readable signup times: burst and spike checks were skipped.');

  return {
    A, clusters, notes, sigCount, cap, unitCost, days,
    n: A.length, high: A.filter(a => a.level === 'high').length, medium: A.filter(a => a.level === 'medium').length,
    paid: A.length - free.length, freeUsage, riskyUsage, riskyCost: riskyUsage * unitCost,
    hasUsage: map.usage >= 0,
  };
}

// ---------------- rendering ----------------
const maskEmail = (e, on) => {
  if (!on || !e.includes('@')) return e;
  const [l, d] = [e.slice(0, e.lastIndexOf('@')), e.slice(e.lastIndexOf('@') + 1)];
  return l.slice(0, 2) + '•••' + '@' + d;
};
const maskIP = (ip, on) => !ip ? '' : !on ? ip : ip.includes('.') ? ip.split('.').slice(0, 2).join('.') + '.•.•' : ip.split(':').slice(0, 2).join(':') + ':•••';

let state = { rows: null, headers: null, name: '', sample: false, result: null };

function setStatus(msg, err) {
  const el = $('status');
  el.textContent = msg;
  el.className = err ? 'status err' : 'status';
}

function load(text, name, sample) {
  const rows = parseCSV(text);
  if (rows.length < 2) { setStatus('That file has no data rows.', true); return; }
  state = { headers: rows[0].map(h => h.trim()), rows: rows.slice(1), name, sample, result: null };
  const map = detect(state.headers);
  $('mapping').innerHTML = ROLES.map(r => `<label>${esc(r.label)}<select id="map-${r.k}"><option value="-1">Not in file</option>${state.headers.map((h, i) => `<option value="${i}"${map[r.k] === i ? ' selected' : ''}>${esc(h)}</option>`).join('')}</select></label>`).join('');
  const uc = state.headers[map.usage] || '';
  if (/cost|spend|usd|\$/i.test(uc)) $('unitCost').value = 1;
  $('fileinfo').textContent = `${name}: ${fmt(state.rows.length)} rows, ${state.headers.length} columns`;
  $('setup').hidden = false;
  setStatus('');
  run();
}

function run() {
  if (!state.rows) return;
  const map = Object.fromEntries(ROLES.map(r => [r.k, +($('map-' + r.k)?.value ?? -1)]));
  if (map.email < 0 && map.ip < 0) { setStatus('Map at least an email or an IP column.', true); return; }
  const unitCost = Math.max(0, parseFloat($('unitCost').value) || 0);
  setStatus('Analyzing…');
  setTimeout(() => {
    const t = performance.now();
    state.result = analyze(state.rows, map, unitCost);
    render(state.result);
    setStatus(`Analyzed ${fmt(state.result.n)} accounts in ${Math.round(performance.now() - t)} ms, in your browser.`);
    $('results').hidden = false;
    if (!state.autoScrolled) { state.autoScrolled = true; $('results').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); }
  }, 20);
}

function render(R) {
  const mask = $('mask').checked;
  const flagged = R.high + R.medium;
  const costLine = R.hasUsage
    ? `<p class="big">${money(R.riskyCost)}</p><p>spent on flagged free accounts in this file${isNaN(R.days) ? '' : ` (${fmt(R.days)} days of signups)`} at ${money(R.unitCost)} per usage unit. They used <b>${pct(R.riskyUsage, R.freeUsage)}</b> of all free-tier usage.</p>`
    : `<p class="big">${pct(flagged, R.n)}</p><p>of accounts look like multi-accounts or abuse. Map a usage column to see the cost.</p>`;
  $('kpi').innerHTML = `
    <div class="slab">${costLine}</div>
    <div class="facts">
      <div><b>${fmt(R.n)}</b><span>accounts analyzed</span></div>
      <div><b>${fmt(R.high)}</b><span>high risk (${pct(R.high, R.n)})</span></div>
      <div><b>${fmt(R.medium)}</b><span>medium risk (${pct(R.medium, R.n)})</span></div>
      <div><b>${fmt(R.clusters.length)}</b><span>linked account rings</span></div>
    </div>`;
  $('demo-note').hidden = !state.sample;
  $('notes').innerHTML = R.notes.map(n => `<li>${esc(n)}</li>`).join('');

  const sigs = Object.entries(R.sigCount).sort((a, b) => b[1] - a[1]);
  const maxS = Math.max(1, ...sigs.map(s => s[1]));
  $('signals').innerHTML = sigs.length ? sigs.map(([k, c]) => `
    <div class="bar"><span class="bl">${esc(SIG[k].label)}</span><span class="bt"><i style="width:${(100 * c / maxS).toFixed(1)}%"></i></span><span class="bn">${fmt(c)}</span></div>`).join('')
    : '<p>No abuse signals found. Either your free tier is clean or the file lacks the useful columns (IP, signup time, usage).</p>';

  $('clusters').innerHTML = R.clusters.slice(0, 8).map((c, i) => {
    const sample = [...new Set(c.g.map(a => a.email))].slice(0, 3).map(e => `<code>${esc(maskEmail(e, mask))}</code>`).join(' ');
    const span = isNaN(c.span) ? '' : c.span < DAY ? `within ${Math.max(1, Math.round(c.span / HOUR))} h` : `over ${Math.round(c.span / DAY)} days`;
    return `<article class="ring">
      <h4>Ring ${i + 1}: ${fmt(c.size)} accounts ${span}</h4>
      <p>${c.reasons.map(([k, n]) => `${esc(SIG[k].label)} (${fmt(n)})`).join(' · ')}</p>
      <p>${fmt(c.ips)} IP${c.ips === 1 ? '' : 's'}${R.hasUsage ? ` · ${fmt(c.usage)} units used · ${money(c.usage * R.unitCost)}` : ''}</p>
      <p class="em">${sample}</p></article>`;
  }).join('') || '<p>No linked groups of 3+ accounts.</p>';

  const top = R.A.filter(a => a.level !== 'low').sort((a, b) => b.score - a.score || b.usage - a.usage).slice(0, 300);
  $('tcount').textContent = top.length < flagged ? `Top ${top.length} of ${fmt(flagged)} flagged accounts` : `${fmt(flagged)} flagged accounts`;
  $('tbody').innerHTML = top.map(a => `<tr>
    <td><span class="lvl ${a.level}">${a.score}</span></td>
    <td><code>${esc(maskEmail(a.email, mask))}</code></td>
    <td>${esc(maskIP(a.ip?.key, mask))}</td>
    <td>${esc(a.sig.slice(0, 3).map(s => s.text).join('; '))}</td></tr>`).join('');

  const share = $('share');
  share.hidden = state.sample;
  if (!state.sample) {
    const url = location.href.split('#')[0];
    const text = `Audited our AI free tier: ${pct(flagged, R.n)} of signups were multi-accounts or abuse${R.hasUsage ? `, using ${pct(R.riskyUsage, R.freeUsage)} of free usage` : ''}. Checked in-browser with ${C.productName || 'FreeTier Audit'}:`;
    share.href = 'https://x.com/intent/post?text=' + encodeURIComponent(text) + '&url=' + encodeURIComponent(url);
  }
}

function csvOut(R) {
  const q = v => /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
  const lines = [['user_id', 'email', 'risk_score', 'risk_level', 'ip', 'signals'].join(',')];
  for (const a of [...R.A].sort((x, y) => y.score - x.score)) lines.push([a.id, a.email, a.score, a.level, a.ip?.key || '', a.sig.map(s => s.text).join('; ')].map(v => q(String(v))).join(','));
  return lines.join('\n');
}

function summary(R) {
  const lines = [
    `Free-tier abuse audit (${state.name})`,
    `Accounts: ${fmt(R.n)} | high risk: ${fmt(R.high)} (${pct(R.high, R.n)}) | medium: ${fmt(R.medium)} (${pct(R.medium, R.n)})`,
  ];
  if (R.hasUsage) lines.push(`Flagged free accounts used ${pct(R.riskyUsage, R.freeUsage)} of free usage: ${money(R.riskyCost)} at ${money(R.unitCost)}/unit`);
  lines.push('Top signals: ' + Object.entries(R.sigCount).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, c]) => `${SIG[k].label} ${c}`).join(', '));
  return lines.join('\n');
}

async function copy(text, btn) {
  const old = btn.textContent;
  try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; }
  catch { btn.textContent = 'Copy blocked'; }
  setTimeout(() => (btn.textContent = old), 1600);
}

// ---------------- wiring ----------------
const file = $('file'), drop = $('drop');
file.addEventListener('change', () => file.files[0] && readFile(file.files[0]));
function readFile(f) {
  if (f.size > 200e6) { setStatus('File is over 200 MB. Export the last 30–90 days only.', true); return; }
  setStatus(`Reading ${f.name}…`);
  const r = new FileReader();
  r.onload = () => load(String(r.result), f.name, false);
  r.onerror = () => setStatus('Could not read that file.', true);
  r.readAsText(f);
}
for (const ev of ['dragenter', 'dragover']) drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); });
for (const ev of ['dragleave', 'drop']) drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); });
drop.addEventListener('drop', e => e.dataTransfer.files[0] && readFile(e.dataTransfer.files[0]));
$('sample').addEventListener('click', () => load(window.FTA_SAMPLE, 'sample_signups.csv (synthetic demo data)', true));
$('rerun').addEventListener('click', run);
$('mask').addEventListener('change', () => state.result && render(state.result));
$('dl').addEventListener('click', () => {
  if (!state.result) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([csvOut(state.result)], { type: 'text/csv' }));
  a.download = 'abuse-audit-scores.csv';
  document.body.append(a); a.click(); a.remove();
});
$('copycsv').addEventListener('click', e => state.result && copy(csvOut(state.result), e.currentTarget));
$('copysum').addEventListener('click', e => state.result && copy(summary(state.result), e.currentTarget));
$('print').addEventListener('click', () => { try { window.print(); } catch {} });
for (const b of document.querySelectorAll('[data-copy]')) b.addEventListener('click', e => copy($(b.dataset.copy).textContent, e.currentTarget));

$('built').textContent = new Date(D.built + 'T00:00:00Z').toLocaleDateString('en-US', { month: 'short', year: 'numeric', timeZone: 'UTC' });
$('ndisp').textContent = fmt(D.disposable.length);
$('ndc').textContent = fmt(n4 + dc6.length);
$('wlist').innerHTML = Object.values(SIG).map(s => `<li><b>${s.w >= 60 ? 'Strong' : s.w >= 25 ? 'Medium' : 'Weak'}</b> ${esc(s.label)}</li>`).join('');
// pilot request dialog (Formspree)
const dlg = $('pilot-dlg'), form = $('pilot-form'), pst = $('pf-status');
const tg = C.telegramUrl || 'https://t.me';
for (const a of document.querySelectorAll('a.tg')) a.href = tg;
const endpoint = C.formspreeEndpoint || 'YOUR_FORMSPREE_ENDPOINT';
form.action = endpoint;
const say = (msg, cls) => { pst.textContent = msg; pst.className = cls || ''; };
$('cta').addEventListener('click', () => { say(''); dlg.showModal(); $('pf-email').focus(); });
$('dlg-close').addEventListener('click', () => dlg.close());
dlg.addEventListener('click', e => { if (e.target === dlg) dlg.close(); });
form.addEventListener('submit', async e => {
  e.preventDefault();
  const email = $('pf-email');
  if (!email.value.trim() || !email.checkValidity()) { say('Enter a valid work email.', 'err'); email.focus(); return; }
  if (!/^https:\/\/formspree\.io\/f\/\w+/.test(endpoint)) { say('The form is not connected yet. Please message us on Telegram.', 'err'); return; }
  const url = $('pf-url');
  if (url.value.trim() && !/^https?:\/\//i.test(url.value.trim())) url.value = 'https://' + url.value.trim();
  const btn = $('pf-send');
  btn.disabled = true;
  say('Sending…');
  try {
    const r = await fetch(endpoint, { method: 'POST', body: new FormData(form), headers: { Accept: 'application/json' } });
    if (r.ok) { form.reset(); say('Thanks! We will reply to your email shortly.', 'ok'); }
    else if (r.status === 429) say('Too many requests. Please wait a minute and try again.', 'err');
    else { const j = await r.json().catch(() => ({})); say((j.errors || []).map(x => x.message).join(' ') || 'Could not send. Please message us on Telegram.', 'err'); }
  } catch { say('Network error. Please try again or message us on Telegram.', 'err'); }
  btn.disabled = false;
});
$('unitCost').value = C.defaultUnitCost ?? 0.04;
for (const el of document.querySelectorAll('.pname')) el.textContent = C.productName || 'FreeTier Audit';

addEventListener('claude:export', e => {
  if (!state.result) return;
  e.detail.setRows('#flagged', state.result.A.filter(a => a.level !== 'low').map(a => ({ Score: String(a.score), Email: a.email, IP: a.ip?.key || '', Signals: a.sig.map(s => s.text).join('; ') })));
});

window.FTA = { analyze, parseCSV, parseIP, parseEmail, detect, dcLabel, parseTime };
}
