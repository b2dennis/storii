import { totpFromFields, totpFields, totpCode, totpRemaining, parseOtpauth } from '../lib/totp.js';
import { host as hostOf, contextMatches } from '../lib/match.js';
import { checkHealth, pwned } from '../lib/health.js';
import { cardBrand, cardDigits, cardMasked, cardValid, normalizeExpiry } from '../lib/card.js';

const app = document.getElementById('app');
const PASSKEY_REQ = new URLSearchParams(location.search).get('passkey'); // a site's passkey request to approve
const FIREFOX = location.protocol === 'moz-extension:';
const IN_WINDOW = new URLSearchParams(location.search).has('window');
const QUICK_SETUP = new URLSearchParams(location.search).get('setup') === 'quick'; // set up passkey unlock (Firefox)
if (new URLSearchParams(location.search).has('window')) document.body.classList.add('window');

const TYPES = { password: 'Password', totp: '2FA code', api_key: 'API key', note: 'Note', card: 'Card', passkey: 'Passkey' };
const BADGE = { password: '••', totp: '2F', api_key: '{}', note: '¶', card: '▭', passkey: '⚿' };

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function call(type, msg = {}) {
  return new Promise((resolve, reject) =>
    chrome.runtime.sendMessage({ type, ...msg }, (r) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      r?.error ? reject(new Error(r.error)) : resolve(r?.result);
    }));
}

let toastTimer;
function toast(text) {
  const t = document.getElementById('toast');
  t.textContent = text;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 1600);
}

async function copy(text, what) {
  await navigator.clipboard.writeText(text);
  toast(`${what} copied`);
  // Clear it later if it is still ours. The popup may be closed by then; that is fine, the copy is best effort.
  setTimeout(async () => {
    try {
      if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText('');
    } catch { /* no focus any more */ }
  }, 30000);
}

const ui = { items: [], tab: null, query: '', view: QUICK_SETUP ? 'settings' : 'list', editing: null, timer: null };

async function currentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab && /^https?:/.test(tab.url || '') ? tab : null;
}

const secrets = () => ui.items.filter((i) => i.kind === 'secret');
const contexts = () => ui.items.filter((i) => i.kind === 'context').sort((a, b) => a.name.localeCompare(b.name));
const byId = (id) => ui.items.find((i) => i.id === id);

function subtitle(s) {
  if (s.type === 'password') return s.fields?.username || '';
  if (s.type === 'totp') return [s.fields?.issuer, s.fields?.account].filter(Boolean).join(' · ');
  if (s.type === 'api_key') return s.fields?.key_id || 'API key';
  if (s.type === 'passkey') return [s.fields?.user_name, s.fields?.rp_id].filter(Boolean).join(' · ');
  if (s.type === 'card') return [cardMasked(s.fields?.number), s.fields?.expiry].filter(Boolean).join(' · ');
  return (s.notes || '').split('\n')[0];
}

function siteSecrets() {
  const h = ui.tab ? hostOf(ui.tab.url) : '';
  if (!h) return [];
  const ctx = new Set(contexts().filter((c) => contextMatches(c, h)).map((c) => c.id));
  return secrets().filter((s) => s.contexts?.some((c) => ctx.has(c)));
}

// Views.

async function render() {
  clearInterval(ui.timer);
  const st = await call('status');
  if (!st.configured) return renderSetup();
  if (!st.unlocked || st.expired) return renderLocked(st);
  try {
    ui.items = await call('items');
  } catch {
    return renderLocked(st);
  }
  if (PASSKEY_REQ) return renderPasskey();
  ui.tab ||= await currentTab();
  if (ui.view === 'edit') return renderEdit();
  if (ui.view === 'detail') return renderDetail();
  if (ui.view === 'contexts') return renderContexts();
  if (ui.view === 'context') return renderContextEdit();
  if (ui.view === 'settings') return renderSettings(st);
  if (ui.view === 'health') return renderHealth();
  if (ui.view === 'trash') return renderTrash();
  if (ui.view === 'password') return renderPassword();
  return renderList(st);
}

// A site asks to create or use a passkey: approve it here (the vault is unlocked by now).
async function renderPasskey() {
  const r = await call('passkeyRequest', { reqId: PASSKEY_REQ });
  const decide = async (action, id) => {
    await call('passkeyDecision', { reqId: PASSKEY_REQ, action, id });
    window.close();
  };
  if (!r) {
    app.innerHTML = '<div class="center"><p class="muted">This request has ended.</p></div>';
    return void setTimeout(() => window.close(), 1500);
  }
  if (r.op === 'get' && !r.passkeys.length) return decide('fallback');
  app.innerHTML = r.op === 'create' ? `<div class="center">
      <h2>Save a passkey?</h2>
      <p>For <b>${esc(r.rpId)}</b>${r.user?.name ? `, as <b>${esc(r.user.name)}</b>` : ''}.</p>
      <p class="muted small">storii keeps it with your passwords and syncs it to your other devices.</p>
      <button class="primary" id="save">Save in storii</button>
      <button id="other">Use another device or passkey manager</button>
      <button class="link" id="cancel">Cancel</button></div>` : `<div class="center">
      <h2>Sign in with a passkey</h2>
      <p class="muted small">${esc(r.rpId)}</p>
      <div class="list" style="width:100%">${r.passkeys.map((p) => `<button class="pk" data-pk="${esc(p.id)}" style="width:100%;text-align:left">
        <b>${esc(p.name)}</b><br><span class="muted small">${esc(p.user)}</span></button>`).join('')}</div>
      <button id="other">Use another device or passkey manager</button>
      <button class="link" id="cancel">Cancel</button></div>`;
  document.getElementById('save')?.addEventListener('click', () => decide('save'));
  app.querySelectorAll('[data-pk]').forEach((b) => (b.onclick = () => decide('use', b.dataset.pk)));
  document.getElementById('other').onclick = () => decide('fallback');
  document.getElementById('cancel').onclick = () => decide('cancel');
}

function renderSetup(register = false) {
  app.innerHTML = `<div class="center">
    <h2>${register ? 'Create a storii account' : 'Log in to storii'}</h2>
    <p class="muted small">Your master password never leaves this device. Without it nobody, including the server, can read your vault.</p>
    <label>Server<input id="server" placeholder="https://storii.example.com" autocomplete="url"></label>
    <label>Username<input id="user" autocomplete="username"></label>
    <label>Master password<input id="pw" type="password" autocomplete="${register ? 'new-password' : 'current-password'}"></label>
    ${register ? '<label>Repeat master password<input id="pw2" type="password" autocomplete="new-password"></label>' : ''}
    <div class="err" id="err"></div>
    <button class="primary" id="go">${register ? 'Create account' : 'Log in'}</button>
    <button class="link" id="switch">${register ? 'I already have an account' : 'Create an account instead'}</button>
  </div>`;
  const $ = (id) => document.getElementById(id);
  $('switch').onclick = () => renderSetup(!register);
  const go = async () => {
    const pw = $('pw').value;
    if (register) {
      if (pw !== $('pw2').value) return ($('err').textContent = 'The passwords don’t match.');
      if (weakMaster(pw)) return ($('err').textContent = 'Use at least 12 characters and three of: lowercase, uppercase, digits, symbols.');
    }
    $('go').disabled = true;
    $('err').textContent = '';
    $('go').textContent = 'Deriving keys…';
    try {
      await call('login', { server: $('server').value, username: $('user').value.trim(), password: pw, register });
      render();
    } catch (e) {
      $('err').textContent = e.message;
      $('go').disabled = false;
      $('go').textContent = register ? 'Create account' : 'Log in';
    }
  };
  $('go').onclick = go;
  app.querySelectorAll('input').forEach((i) => i.addEventListener('keydown', (e) => e.key === 'Enter' && go()));
  $('server').focus();
}

// Quick unlock with a passkey (Windows Hello, Touch ID, a phone, a security key) through the WebAuthn PRF extension.
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// Firefox (and Zen) only allow WebAuthn in extension pages for a website the extension may access (Firefox 150+), so
// the passkey belongs to the storii server's host there; without one it fails with "The operation is insecure".
// Firefox also closes the toolbar popup when the passkey dialog opens, so it runs in a storii window instead.
const TOO_OLD = 'This browser doesn’t let extensions use passkeys. Firefox and Zen need version 150 or later.';

function firefoxRpId(server) {
  const host = new URL(server).hostname;
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(host) || /^[0-9.]+$/.test(host)) {
    throw new Error('In Firefox and Zen, passkey unlock needs a storii server with a domain name (not an IP address).');
  }
  return host;
}

async function openWindow(query) {
  await chrome.windows.create({ url: chrome.runtime.getURL(`popup/popup.html?window=1${query}`), type: 'popup', width: 380, height: 600 });
  if (!IN_WINDOW) window.close();
}

async function quickSetup(st) {
  if (!window.PublicKeyCredential) throw new Error('This browser has no passkey support.');
  const rpId = FIREFOX ? firefoxRpId(st.server) : undefined;
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const cred = await navigator.credentials.create({ publicKey: {
    rp: rpId ? { name: 'storii', id: rpId } : { name: 'storii' },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: `${st.username} (storii)`, displayName: `storii: ${st.username}` },
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { userVerification: 'required', residentKey: 'discouraged' },
    hints: ['client-device'],
    extensions: { prf: { eval: { first: salt } } },
  } });
  const ext = cred.getClientExtensionResults().prf;
  if (!ext?.enabled) throw new Error('This authenticator can’t unlock storii (it lacks the PRF extension). Try another one.');
  // Some authenticators only evaluate PRF on sign-in, not at creation.
  const prf = ext.results?.first || (await quickAssert(b64(cred.rawId), b64(salt), rpId));
  await call('quickUnlockSetup', { prf: b64(prf), credentialId: b64(cred.rawId), salt: b64(salt), rpId });
}

async function quickAssert(credentialId, salt, rpId) {
  const cred = await navigator.credentials.get({ publicKey: {
    ...(rpId ? { rpId } : {}),
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    allowCredentials: [{ type: 'public-key', id: unb64(credentialId) }],
    userVerification: 'required',
    extensions: { prf: { eval: { first: unb64(salt) } } },
  } });
  const first = cred.getClientExtensionResults().prf?.results?.first;
  if (!first) throw new Error('The authenticator didn’t return a key.');
  return first;
}

async function quickUnlockNow() {
  const q = await call('quickUnlockInfo');
  await call('quickUnlock', { prf: b64(await quickAssert(q.credentialId, q.salt, q.rpId)) });
}

function renderLocked(st) {
  if (st.expired) {
    app.innerHTML = `<div class="center"><h2>Session ended</h2>
      <p class="muted">This browser was signed out of ${esc(st.server)} (master password changed or session revoked).</p>
      <button class="primary" id="again">Log in again</button></div>`;
    document.getElementById('again').onclick = async () => {
      await call('logout');
      renderSetup();
      document.getElementById('server').value = st.server;
      document.getElementById('user').value = st.username;
      document.getElementById('pw').focus();
    };
    return;
  }
  app.innerHTML = `<div class="center">
    <h2>storii is locked</h2>
    <p class="muted small">${esc(st.username)} · ${esc(st.server)}</p>
    <label>Master password<input id="pw" type="password" autocomplete="current-password" autofocus></label>
    <div class="err" id="err"></div>
    <button class="primary" id="go">Unlock</button>
    <button id="quick" hidden>Unlock with passkey</button>
    <button class="link" id="out">Log out of this browser</button>
  </div>`;
  const pw = document.getElementById('pw');
  const done = () => (document.body.classList.contains('window') && !PASSKEY_REQ ? window.close() : render());
  call('quickUnlockInfo').then((q) => {
    if (!q) return;
    // Firefox would close this popup when the passkey dialog opens: unlock in a storii window instead.
    if (FIREFOX && !IN_WINDOW) return openWindow('');
    const b = document.getElementById('quick');
    b.hidden = false;
    const run = async () => {
      document.getElementById('err').textContent = '';
      try {
        await quickUnlockNow();
        done();
      } catch (e) {
        // Cancelled: leave the master password field for the user.
        if (e.name === 'SecurityError') document.getElementById('err').textContent = TOO_OLD;
        else if (e.name !== 'NotAllowedError' && e.name !== 'AbortError') document.getElementById('err').textContent = e.message;
        pw.focus();
      }
    };
    b.onclick = run;
    run(); // straight away: one tap on the fingerprint reader, no typing
  }).catch(() => {});
  const go = async () => {
    document.getElementById('go').disabled = true;
    try {
      await call('unlock', { password: pw.value });
      if (document.body.classList.contains('window') && !PASSKEY_REQ) return window.close();
      render();
    } catch (e) {
      document.getElementById('err').textContent = e.message;
      document.getElementById('go').disabled = false;
      pw.select();
    }
  };
  document.getElementById('go').onclick = go;
  pw.addEventListener('keydown', (e) => e.key === 'Enter' && go());
  document.getElementById('out').onclick = async () => {
    if (confirm('Log out? The local copy of the vault is removed from this browser.')) {
      await call('logout');
      render();
    }
  };
  pw.focus();
}

function header(title, extra = '') {
  return `<header><h1>${title}</h1>${extra}</header>`;
}

async function renderList(st) {
  const pending = ui.tab ? await call('pendingForTab', { tabId: ui.tab.id }) : null;
  app.innerHTML = header(`storii<small>${esc(st.username)}</small>`, `
      <button class="icon" id="add" title="Add a secret">＋</button>
      <button class="icon" id="ctxs" title="Contexts">⌂</button>
      <button class="icon" id="sync" title="Sync">⟳</button>
      <button class="icon" id="settings" title="Settings">⚙</button>
      <button class="icon" id="lock" title="Lock">🔒</button>`) +
    `<div class="pad" style="padding-bottom:0"><input id="q" type="search" placeholder="Search secrets and contexts" value="${esc(ui.query)}"></div>
    ${pending ? `<div class="banner"><b>${pending.kind === 'card' ? 'Save this card?' : `${pending.existingId ? 'Update' : 'Save'} the login for ${esc(pending.host)}?`}</b>
      <div class="muted small">${pending.kind === 'card' ? `•••• ${esc(pending.card.number.slice(-4))}` : esc(pending.username || 'no username')}</div>
      <div class="row" style="margin-top:8px"><button id="pdiscard">Not now</button><button class="primary" id="psave">Save</button></div></div>` : ''}
    <div id="lists"></div>`;
  const $ = (id) => document.getElementById(id);
  $('add').onclick = () => openEdit(null);
  $('ctxs').onclick = () => { ui.view = 'contexts'; render(); };
  $('settings').onclick = () => { ui.view = 'settings'; render(); };
  $('lock').onclick = async () => { await call('lock'); render(); };
  $('sync').onclick = async () => {
    try {
      await call('sync');
      toast('Up to date');
    } catch (e) {
      toast(e.message);
    }
    render();
  };
  if (pending) {
    $('psave').onclick = async () => { await call('savePendingForTab', { tabId: ui.tab.id }); toast('Saved'); render(); };
    $('pdiscard').onclick = async () => { await call('savePendingForTab', { tabId: ui.tab.id, discard: true }); render(); };
  }
  const q = $('q');
  q.oninput = () => { ui.query = q.value; drawLists(); };
  q.focus();
  drawLists();
  ui.timer = setInterval(updateCodes, 1000);
}

function rowHtml(s, fill) {
  const isTotp = s.type === 'totp';
  return `<div class="item" data-id="${s.id}">
    <div class="badge">${BADGE[s.type] || '?'}</div>
    <div class="main"><div class="name">${esc(s.name)}</div><div class="sub">${esc(subtitle(s))}</div></div>
    ${isTotp ? `<span class="code" data-code="${s.id}"></span><span class="ring" data-ring="${s.id}"></span>` : ''}
    ${fill && (s.type === 'password' || isTotp) ? `<button class="icon" data-fill="${s.id}" title="Fill on this page">↧</button>` : ''}
    ${s.type !== 'note' && s.type !== 'passkey' ? `<button class="icon" data-copy="${s.id}" title="Copy">⧉</button>` : ''}
  </div>`;
}

function drawLists() {
  const q = ui.query.trim().toLowerCase();
  const ctxName = (s) => (s.contexts || []).map((c) => byId(c)?.name || '').join(' ');
  const match = (s) => !q || `${s.name} ${subtitle(s)} ${ctxName(s)} ${TYPES[s.type]}`.toLowerCase().includes(q);
  const site = siteSecrets().filter(match);
  const siteIds = new Set(site.map((s) => s.id));
  const rest = secrets().filter((s) => match(s) && !siteIds.has(s.id)).sort((a, b) => a.name.localeCompare(b.name));
  let html = '';
  if (ui.tab && hostOf(ui.tab.url)) {
    html += `<div class="section">This site · ${esc(hostOf(ui.tab.url))}</div><div class="list">${
      site.length ? site.map((s) => rowHtml(s, true)).join('') : '<div class="muted small" style="padding:6px 8px">Nothing saved for this site.</div>'}</div>`;
  }
  html += `<div class="section">${q ? 'Results' : 'All secrets'}</div><div class="list">${rest.map((s) => rowHtml(s, false)).join('') ||
    (secrets().length ? '<div class="empty">No matches.</div>' : '<div class="empty">Your vault is empty. Add a password, 2FA code or API key with ＋.</div>')}</div>`;
  const lists = document.getElementById('lists');
  lists.innerHTML = html;
  lists.querySelectorAll('.item').forEach((el) => (el.onclick = () => { ui.editing = el.dataset.id; ui.view = 'detail'; ui.detailReturn = null; render(); }));
  lists.querySelectorAll('[data-copy]').forEach((b) => (b.onclick = async (e) => {
    e.stopPropagation();
    const s = byId(b.dataset.copy);
    if (s.type === 'totp') return copy(await totpCode(totpFromFields(s.fields)), '2FA code');
    if (s.type === 'card') return copy(cardDigits(s.fields.number), 'Card number');
    copy(s.type === 'api_key' ? s.fields.key : s.fields.password, TYPES[s.type]);
  }));
  lists.querySelectorAll('[data-fill]').forEach((b) => (b.onclick = async (e) => {
    e.stopPropagation();
    try {
      await call('fillTab', { tabId: ui.tab.id, id: b.dataset.fill });
      window.close();
    } catch (err) {
      toast('Can’t fill this page: ' + err.message);
    }
  }));
  updateCodes();
}

async function updateCodes() {
  for (const el of document.querySelectorAll('[data-code]')) {
    try {
      const t = totpFromFields(byId(el.dataset.code).fields);
      const code = await totpCode(t);
      el.textContent = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
      const ring = document.querySelector(`[data-ring="${el.dataset.code}"]`);
      if (ring) ring.textContent = `${totpRemaining(t)}s`;
    } catch {
      el.textContent = 'invalid';
    }
  }
}

function field(k, v, { secret = false, copyable = true, what = k } = {}) {
  return `<div class="detail-field"><span class="k">${esc(k)}</span>
    <span class="v" ${secret ? `data-secret="${esc(v)}"` : ''}>${secret ? '••••••••' : esc(v)}</span>
    ${secret ? '<button class="icon" data-reveal title="Show">👁</button>' : ''}
    ${copyable ? `<button class="icon" data-copyval="${esc(v)}" data-what="${esc(what)}" title="Copy">⧉</button>` : ''}</div>`;
}

function renderDetail() {
  const s = byId(ui.editing);
  if (!s) { ui.view = 'list'; return render(); }
  let body = '';
  const f = s.fields || {};
  if (s.type === 'password') {
    if (f.username) body += field('Username', f.username);
    body += field('Password', f.password || '', { secret: true });
  } else if (s.type === 'totp') {
    body += `<div class="detail-field"><span class="k">Code</span><span class="v"><span class="code" data-code="${s.id}"></span>
      <span class="ring" data-ring="${s.id}"></span></span><button class="icon" id="copycode" title="Copy">⧉</button></div>`;
    if (f.issuer) body += field('Issuer', f.issuer);
    if (f.account) body += field('Account', f.account);
  } else if (s.type === 'api_key') {
    if (f.key_id) body += field('Key ID', f.key_id);
    body += field('Key', f.key || '', { secret: true });
  } else if (s.type === 'passkey') {
    body += field('Website', f.rp_id || '', { copyable: false });
    if (f.user_name) body += field('Account', f.user_name);
    body += `<div class="muted small" style="margin:8px 0">Sites ask storii for this passkey when you sign in; it can't be copied.</div>`;
  } else if (s.type === 'card') {
    if (f.cardholder) body += field('Cardholder', f.cardholder);
    body += field(['Number', cardBrand(f.number)].filter(Boolean).join(' · '), cardDigits(f.number), { secret: true, what: 'Card number' });
    if (f.expiry) body += field('Expiry', f.expiry);
    if (f.cvc) body += field('CVC', f.cvc, { secret: true, what: 'CVC' });
  }
  const known = ['username', 'password', 'secret', 'issuer', 'account', 'algorithm', 'digits', 'period', 'key', 'key_id', 'cardholder', 'number', 'expiry', 'cvc'];
  for (const [k, v] of Object.entries(f)) if (!known.includes(k)) body += field(k, v);
  for (const c of s.custom || []) body += field(c.name, c.value, { secret: c.hidden });
  if (s.notes) body += `<div class="detail-field"><span class="k">Notes</span><span class="v" style="white-space:pre-wrap">${esc(s.notes)}</span></div>`;
  const ctxs = (s.contexts || []).map(byId).filter(Boolean);
  body += `<div class="detail-field"><span class="k">Contexts</span><span class="v chips">${
    ctxs.map((c) => `<span class="chip" style="padding-right:9px">${esc(c.name)}</span>`).join('') || '<span class="muted">none</span>'}</span></div>`;
  if (s.history?.length) {
    const what = { password: 'Password', key: 'Key' };
    body += `<details class="history"><summary class="muted small">Earlier ${s.history.every((h) => h.field === 'key') ? 'keys' : 'passwords'} (${s.history.length})</summary>${
      s.history.map((h) => field(`${what[h.field] || h.field} until ${new Date(h.changed_at).toLocaleDateString()}`, h.value,
        { secret: true, what: `Earlier ${(what[h.field] || h.field).toLowerCase()}` })).join('')}</details>`;
  }
  app.innerHTML = header(`<button class="icon" id="back">‹</button> ${esc(s.name)}`, `<button id="edit">Edit</button>`) +
    `<div class="pad"><div class="muted small">${TYPES[s.type] || s.type}<span id="shared"></span></div>${body}</div>`;
  if (s.share) call('shares').then(({ shares }) => {
    const sh = shares.find((x) => x.id === s.share);
    const el = document.getElementById('shared');
    if (sh && el) el.textContent = ` · shared in ${sh.name}`;
  }).catch(() => {});
  document.getElementById('back').onclick = () => { ui.view = ui.detailReturn || 'list'; render(); };
  document.getElementById('edit').onclick = () => openEdit(s.id);
  app.querySelectorAll('[data-copyval]').forEach((b) => (b.onclick = () => copy(b.dataset.copyval, b.dataset.what)));
  app.querySelectorAll('[data-reveal]').forEach((b) => (b.onclick = () => {
    const v = b.previousElementSibling;
    v.textContent = v.textContent.startsWith('•') ? v.dataset.secret : '••••••••';
  }));
  document.getElementById('copycode')?.addEventListener('click', async () => copy(await totpCode(totpFromFields(f)), '2FA code'));
  updateCodes();
  ui.timer = setInterval(updateCodes, 1000);
}

function generate(n = 20) {
  const sets = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*.()'];
  const all = sets.join('');
  for (;;) {
    const r = crypto.getRandomValues(new Uint32Array(n));
    const p = [...r].map((x) => all[x % all.length]).join('');
    if (sets.every((s) => [...p].some((c) => s.includes(c)))) return p;
  }
}

function openEdit(id) {
  ui.editing = id;
  ui.draft = null;
  ui.view = 'edit';
  render();
}

function renderEdit() {
  const existing = ui.editing ? byId(ui.editing) : null;
  const d = (ui.draft ||= existing ? structuredClone(existing) : {
    kind: 'secret', type: 'password', name: ui.tab ? hostOf(ui.tab.url) : '', fields: {},
    contexts: [], _siteContext: !!ui.tab,
  });
  const f = d.fields;
  const typeFields = {
    password: `<label>Username<input data-f="username" value="${esc(f.username)}" autocomplete="off"></label>
      <label>Password<div class="row"><input data-f="password" value="${esc(f.password)}" type="password" autocomplete="new-password">
      <button class="fixed" id="gen" type="button" title="Generate">⚄</button><button class="fixed" id="show" type="button" title="Show">👁</button></div></label>`,
    totp: `<label>Setup key or otpauth:// link<input id="totpin" value="${esc(f.secret)}" placeholder="JBSW Y3DP EHPK 3PXP or otpauth://totp/…" autocomplete="off"></label>
      <div class="row"><label>Issuer<input data-f="issuer" value="${esc(f.issuer)}"></label><label>Account<input data-f="account" value="${esc(f.account)}"></label></div>
      <div class="muted small" id="totppreview"></div>`,
    api_key: `<label>Key<input data-f="key" value="${esc(f.key)}" type="password" autocomplete="off"></label>
      <label>Key ID (optional)<input data-f="key_id" value="${esc(f.key_id)}"></label>`,
    note: '',
    card: `<label>Cardholder<input data-f="cardholder" value="${esc(f.cardholder)}" autocomplete="off"></label>
      <label>Card number<input data-f="number" value="${esc(f.number)}" inputmode="numeric" autocomplete="off"></label>
      <div class="row"><label>Expiry (MM/YY)<input data-f="expiry" value="${esc(f.expiry)}" placeholder="MM/YY" autocomplete="off"></label>
      <label>CVC<input data-f="cvc" value="${esc(f.cvc)}" type="password" inputmode="numeric" autocomplete="off"></label></div>`,
  };
  const linked = d.contexts.map(byId).filter(Boolean);
  const siteHost = ui.tab ? hostOf(ui.tab.url) : '';
  const siteCtx = siteHost && contexts().find((c) => (c.urls || []).some((u) => hostOf(u) === siteHost));
  app.innerHTML = header(`<button class="icon" id="back">‹</button> ${existing ? 'Edit' : 'New secret'}`) + `<div class="form">
    <label>Type<select id="type" ${existing ? 'disabled' : ''}>${Object.entries(TYPES).filter(([k]) => k !== 'passkey' || existing).map(([k, v]) =>
      `<option value="${k}" ${d.type === k ? 'selected' : ''}>${v}</option>`).join('')}</select></label>
    <label>Name<input id="name" value="${esc(d.name)}"></label>
    ${typeFields[d.type]}
    <label>Notes<textarea id="notes">${esc(d.notes)}</textarea></label>
    <div><div class="muted small" style="margin-bottom:6px">Contexts (apps and websites this belongs to)</div>
      <div class="chips">${linked.map((c) => `<span class="chip">${esc(c.name)}<button data-unlink="${c.id}" title="Remove">×</button></span>`).join('')}
      ${d._siteContext && siteHost && !siteCtx ? `<span class="chip">${esc(siteHost)} (new)<button id="nosite" title="Remove">×</button></span>` : ''}</div>
      <div class="row" style="margin-top:6px"><select id="ctxpick"><option value="">Add a context…</option>
        ${siteHost && !siteCtx && !d._siteContext ? `<option value="__site">This site (${esc(siteHost)})</option>` : ''}
        ${contexts().filter((c) => !d.contexts.includes(c.id)).map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join('')}
        <option value="__new">New context…</option></select></div></div>
    <div class="err" id="err"></div>
    <div class="row">${existing ? '<button class="danger fixed" id="del">Delete</button>' : ''}<button class="primary" id="save">Save</button></div>
  </div>`;
  const $ = (id) => document.getElementById(id);
  // Keep the draft in sync with the inputs, so re-rendering (type change, contexts) loses nothing.
  const collect = () => {
    d.name = $('name').value;
    d.notes = $('notes').value;
    app.querySelectorAll('[data-f]').forEach((i) => (f[i.dataset.f] = i.value));
    if ($('totpin')) f.secret = $('totpin').value;
  };
  if (!existing && siteCtx && !d.contexts.includes(siteCtx.id) && d._siteContext) {
    d.contexts.push(siteCtx.id);
    d._siteContext = false;
    return renderEdit();
  }
  $('back').onclick = () => { ui.view = existing ? 'detail' : 'list'; render(); };
  $('type').onchange = () => {
    collect();
    d.type = $('type').value;
    // A card belongs to no website by default (it's used on many).
    if (d.type === 'card' && !existing) {
      d._siteContext = false;
      d.contexts = d.contexts.filter((c) => c !== siteCtx?.id);
    }
    renderEdit();
  };
  $('gen')?.addEventListener('click', () => { const i = app.querySelector('[data-f=password]'); i.value = generate(); i.type = 'text'; });
  $('show')?.addEventListener('click', () => { const i = app.querySelector('[data-f=password]'); i.type = i.type === 'password' ? 'text' : 'password'; });
  $('nosite')?.addEventListener('click', () => { collect(); d._siteContext = false; renderEdit(); });
  app.querySelectorAll('[data-unlink]').forEach((b) => (b.onclick = () => {
    collect();
    d.contexts = d.contexts.filter((c) => c !== b.dataset.unlink);
    renderEdit();
  }));
  $('ctxpick').onchange = () => {
    collect();
    const v = $('ctxpick').value;
    if (v === '__site') d._siteContext = true;
    else if (v === '__new') {
      ui.ctxReturn = 'edit';
      ui.ctxEditing = null;
      ui.view = 'context';
      return render();
    } else if (v) d.contexts.push(v);
    renderEdit();
  };
  const preview = async () => {
    const p = $('totppreview');
    if (!p) return;
    const v = $('totpin').value.trim();
    if (!v) return (p.textContent = '');
    try {
      const t = v.startsWith('otpauth://') ? parseOtpauth(v) : totpFromFields({ ...f, secret: v });
      p.textContent = `Current code: ${await totpCode(t)}`;
    } catch (e) {
      p.textContent = e.message;
    }
  };
  $('totpin')?.addEventListener('input', preview);
  preview();
  $('del')?.addEventListener('click', async () => {
    if (!confirm(`Delete ${existing.name}? It stays in the trash for 30 days.`)) return;
    await call('delete', { ids: [existing.id] });
    toast('Moved to the trash');
    ui.view = 'list';
    render();
  });
  $('save').onclick = async () => {
    collect();
    const err = $('err');
    err.textContent = '';
    const item = { kind: 'secret', type: d.type, name: d.name.trim(), contexts: [...d.contexts], fields: {}, notes: d.notes || undefined,
      custom: d.custom, created_at: d.created_at };
    for (const [k, v] of Object.entries(f)) if (v) item.fields[k] = v;
    if (d.type === 'totp') {
      try {
        const raw = (f.secret || '').trim();
        const t = raw.startsWith('otpauth://') ? parseOtpauth(raw) : totpFromFields({ ...f, secret: raw });
        if (f.issuer) t.issuer = f.issuer;
        if (f.account) t.account = f.account;
        item.fields = totpFields(t);
        if (!item.name) item.name = t.issuer || t.account;
      } catch (e) {
        return (err.textContent = e.message);
      }
    }
    if (d.type === 'card') {
      if (!cardValid(f.number)) return (err.textContent = 'That card number isn’t valid. Check for a typo.');
      item.fields.number = cardDigits(f.number);
      if (f.expiry) {
        item.fields.expiry = normalizeExpiry(f.expiry);
        if (!item.fields.expiry) return (err.textContent = 'Write the expiry as MM/YY.');
      }
      if (!item.name) item.name = `${cardBrand(f.number) || 'Card'} ${cardDigits(f.number).slice(-4)}`.replace(/^./, (c) => c.toUpperCase());
    }
    if (!item.name) return (err.textContent = 'Give it a name.');
    const changes = [];
    if (d._siteContext && siteHost && !siteCtx) {
      const cid = crypto.randomUUID();
      // A shared secret's new context goes into its share, where every member sees it.
      changes.push({ id: cid, share: existing?.share, item: { kind: 'context', name: siteHost, context_type: 'website', urls: [`https://${siteHost}`] } });
      item.contexts.push(cid);
    }
    changes.push({ id: existing?.id, item });
    try {
      const ids = await call('saveMany', { changes });
      ui.editing = ids[ids.length - 1];
      ui.view = 'detail';
      toast('Saved');
      render();
    } catch (e) {
      err.textContent = e.message;
    }
  };
  $('name').focus();
}

function renderContexts() {
  const count = (c) => secrets().filter((s) => s.contexts?.includes(c.id)).length;
  app.innerHTML = header('<button class="icon" id="back">‹</button> Contexts', '<button class="icon" id="add" title="New context">＋</button>') +
    `<p class="pad muted small" style="margin:0">A context is an app or website. Secrets in a context are offered wherever it matches.</p>
    <div class="list">${contexts().map((c) => `<div class="item" data-id="${c.id}"><div class="badge">${c.context_type === 'app' ? '▣' : c.context_type === 'website' ? '◍' : '◇'}</div>
      <div class="main"><div class="name">${esc(c.name)}</div><div class="sub">${esc([...(c.urls || []), ...(c.android_packages || [])].join(', ') || 'no URLs')}</div></div>
      <span class="muted small">${count(c)}</span></div>`).join('') || '<div class="empty">No contexts yet.</div>'}</div>`;
  document.getElementById('back').onclick = () => { ui.view = 'list'; render(); };
  document.getElementById('add').onclick = () => { ui.ctxEditing = null; ui.ctxReturn = 'contexts'; ui.view = 'context'; render(); };
  app.querySelectorAll('.item').forEach((el) => (el.onclick = () => { ui.ctxEditing = el.dataset.id; ui.ctxReturn = 'contexts'; ui.view = 'context'; render(); }));
}

function renderContextEdit() {
  const c = ui.ctxEditing ? byId(ui.ctxEditing) : null;
  const siteHost = ui.tab ? hostOf(ui.tab.url) : '';
  const linked = c ? secrets().filter((s) => s.contexts?.includes(c.id)) : [];
  app.innerHTML = header(`<button class="icon" id="back">‹</button> ${c ? esc(c.name) : 'New context'}`) + `<div class="form">
    <label>Name<input id="name" value="${esc(c?.name || siteHost)}"></label>
    <label>Type<select id="type">${['website', 'app', 'other'].map((t) => `<option ${(c?.context_type || 'website') === t ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
    <label>Website URLs (one per line)<textarea id="urls">${esc((c?.urls || (siteHost ? [`https://${siteHost}`] : [])).join('\n'))}</textarea></label>
    <label>Android apps (package names, one per line)<textarea id="apps" placeholder="com.example.app">${esc((c?.android_packages || []).join('\n'))}</textarea></label>
    ${c ? `<div class="muted small">${linked.length ? 'Secrets: ' + linked.map((s) => esc(s.name)).join(', ') : 'No secrets in this context.'}</div>` : ''}
    <div class="err" id="err"></div>
    <div class="row">${c ? '<button class="danger fixed" id="del">Delete</button>' : ''}<button class="primary" id="save">Save</button></div></div>`;
  const $ = (id) => document.getElementById(id);
  const back = () => { ui.view = ui.ctxReturn || 'contexts'; render(); };
  $('back').onclick = back;
  $('del')?.addEventListener('click', async () => {
    if (!confirm(`Delete the context ${c.name}? Its secrets are kept.`)) return;
    await call('delete', { ids: [c.id] });
    back();
  });
  $('save').onclick = async () => {
    const lines = (id) => $(id).value.split('\n').map((s) => s.trim()).filter(Boolean);
    const item = { ...(c || {}), kind: 'context', name: $('name').value.trim(), context_type: $('type').value,
      urls: lines('urls'), android_packages: lines('apps') };
    delete item.id;
    if (!item.name) return ($('err').textContent = 'Give it a name.');
    const id = await call('save', { id: c?.id, item });
    if (ui.ctxReturn === 'edit' && ui.draft) ui.draft.contexts.push(id);
    back();
  };
}

// Weak and reused passwords, and (when asked) which ones Have I Been Pwned has seen in breaches.
function renderHealth() {
  const items = Object.fromEntries(ui.items.map((i) => [i.id, i]));
  const h = checkHealth(items);
  const row = (id, note) => {
    const s = items[id];
    return `<div class="item" data-id="${id}"><div class="badge">${BADGE.password}</div>
      <div class="main"><div class="name">${esc(s.name)}</div><div class="sub">${esc(note || subtitle(s))}</div></div></div>`;
  };
  const b = ui.breaches;
  const breached = b ? Object.entries(b.found).sort((x, y) => y[1] - x[1]) : [];
  const section = (title, body) => `<div class="section">${title}</div><div class="list">${body}</div>`;
  app.innerHTML = header('<button class="icon" id="back">‹</button> Password health') +
    (b && breached.length ? section('Found in data breaches — change these first',
      breached.map(([id, n]) => row(id, `Seen ${n.toLocaleString()} times`)).join('')) : '') +
    (h.reused.length ? section('Reused passwords', h.reused.map((g, i) =>
      `${i ? '<div class="group-gap"></div>' : ''}${g.map((id) => row(id)).join('')}`).join('')) : '') +
    (h.weak.length ? section('Weak passwords', h.weak.map((id) => row(id)).join('')) : '') +
    (!h.reused.length && !h.weak.length && !breached.length ? '<div class="empty">No reused or weak passwords.</div>' : '') +
    `<div class="form">
      <button id="breach" ${ui.checking ? 'disabled' : ''}>${ui.checking ? 'Checking…' : b ? (breached.length ? 'Check again' : 'None found in breaches · check again') : 'Check for data breaches'}</button>
      <div class="muted small">Asks Have I Been Pwned. Only the first 5 characters of each password’s SHA-1 hash are sent,
        so neither they nor anyone watching can tell which password was checked.</div>
      <div class="err" id="err"></div></div>`;
  document.getElementById('back').onclick = () => { ui.view = 'settings'; render(); };
  app.querySelectorAll('.item').forEach((el) => (el.onclick = () => { ui.editing = el.dataset.id; ui.view = 'detail'; ui.detailReturn = 'health'; render(); }));
  document.getElementById('breach').onclick = async () => {
    ui.checking = true;
    renderHealth();
    try {
      const byPw = new Map();
      for (const [id, it] of Object.entries(items)) {
        const pw = it.kind === 'secret' && it.type === 'password' && it.fields?.password;
        if (pw) byPw.set(pw, [...(byPw.get(pw) || []), id]);
      }
      const found = {};
      for (const [pw, ids] of byPw) {
        const n = await pwned(pw);
        if (n > 0) for (const id of ids) found[id] = n;
      }
      ui.breaches = { found };
    } catch (e) {
      ui.checking = false;
      if (ui.view === 'health') { renderHealth(); document.getElementById('err').textContent = e.message; }
      return;
    }
    ui.checking = false;
    if (ui.view === 'health') renderHealth();
  };
}

// Deleted items the server keeps for a while: restore them, or forget them for good.
async function renderTrash() {
  app.innerHTML = header('<button class="icon" id="back">‹</button> Recently deleted') + '<div class="empty">Loading…</div>';
  document.getElementById('back').onclick = () => { ui.view = 'settings'; render(); };
  let t;
  try {
    t = await call('trash');
  } catch (e) {
    app.querySelector('.empty').textContent = e.message;
    return;
  }
  if (ui.view !== 'trash') return;
  const when = (iso) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
  app.innerHTML = header('<button class="icon" id="back">‹</button> Recently deleted',
    t.items.length ? '<button id="empty" class="danger">Empty</button>' : '') +
    `<p class="pad muted small" style="margin:0">Deleted secrets and contexts are kept for ${t.days} days.</p>
    <div class="list">${t.items.map((d) => `<div class="item trashed" data-id="${d.id}">
      <div class="badge">${d.kind === 'context' ? '◍' : BADGE[d.type] || '?'}</div>
      <div class="main"><div class="name">${esc(d.name)}</div><div class="sub">${esc(d.kind === 'context' ? 'Context' : TYPES[d.type] || d.type)} · deleted ${esc(when(d.deleted_at))}${d.share ? ` · in ${esc(d.share_name || 'a share')}` : ''}</div></div>
      <button data-restore="${d.id}">Restore</button></div>`).join('') || '<div class="empty">Nothing deleted recently.</div>'}</div>`;
  document.getElementById('back').onclick = () => { ui.view = 'settings'; render(); };
  app.querySelectorAll('[data-restore]').forEach((b) => (b.onclick = async () => {
    b.disabled = true;
    try {
      await call('restore', { ids: [b.dataset.restore] });
      ui.items = await call('items');
      toast('Restored');
    } catch (e) {
      toast(e.message);
    }
    renderTrash();
  }));
  document.getElementById('empty')?.addEventListener('click', async () => {
    const shared = t.items.some((d) => d.share) ? ' Shared ones are gone for everyone in their share.' : '';
    if (!confirm(`Forget ${t.items.length} deleted item(s) for good?${shared}`)) return;
    await call('emptyTrash', { ids: t.items.map((d) => d.id) });
    renderTrash();
  });
}

// Same rule as the CLI: 12+ characters and three kinds.
function weakMaster(pw) {
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) => r.test(pw)).length;
  return [...pw].length < 12 || kinds < 3;
}

function renderPassword() {
  app.innerHTML = header('<button class="icon" id="back">‹</button> Master password') + `<div class="form">
    <label>Current master password<input id="cur" type="password" autocomplete="current-password"></label>
    <label>New master password<input id="pw" type="password" autocomplete="new-password"></label>
    <label>Repeat it<input id="pw2" type="password" autocomplete="new-password"></label>
    <div class="muted small">Your secrets stay as they are. Every other device is logged out and needs the new password.
      There is no way to recover it if you forget it.</div>
    <div class="err" id="err"></div>
    <button class="primary" id="go">Change</button></div>`;
  const $ = (id) => document.getElementById(id);
  $('back').onclick = () => { ui.view = 'settings'; render(); };
  $('cur').focus();
  $('go').onclick = async () => {
    const pw = $('pw').value;
    $('err').textContent = '';
    if (weakMaster(pw)) return void ($('err').textContent = 'Use at least 12 characters and three of: lowercase, uppercase, digits, symbols.');
    if (pw !== $('pw2').value) return void ($('err').textContent = 'The new passwords don’t match.');
    if (pw === $('cur').value) return void ($('err').textContent = 'That’s the current password.');
    $('go').disabled = true;
    $('go').textContent = 'Deriving keys…';
    try {
      await call('changePassword', { current: $('cur').value, password: pw });
      toast('Master password changed');
      ui.view = 'settings';
      render();
    } catch (e) {
      $('err').textContent = e.message;
      $('go').disabled = false;
      $('go').textContent = 'Change';
    }
  };
}

async function renderSettings(st) {
  const s = await call('settings', {});
  app.innerHTML = header('<button class="icon" id="back">‹</button> Settings') + `<div class="form">
    <label>Lock after inactivity<select id="lock">${[1, 5, 15, 30, 60, 240, 0].map((m) =>
      `<option value="${m}" ${s.lockMinutes === m ? 'selected' : ''}>${m === 0 ? 'Only when the browser closes' : m < 60 ? `${m} minutes` : `${m / 60} hours`}</option>`).join('')}</select></label>
    <div class="toggle"><label><input type="checkbox" id="quick" ${(await call('quickUnlockInfo')) ? 'checked' : ''}>
      Unlock with a passkey</label>
      <div class="muted small">Windows Hello, Touch ID, your phone or a security key instead of the master password. Set up per browser.</div>
      <div class="err" id="qerr"></div></div>
    <button id="health">Password health…</button>
    <button id="trash">Recently deleted…</button>
    <button id="import">Import passwords from a browser…</button>
    <button id="backups">Backups…</button>
    <button id="sharing">Sharing…</button>
    <button id="password">Change master password…</button>
    <div class="muted small">Logged in as <b>${esc(st.username)}</b> on ${esc(st.server)}.</div>
    <div class="muted small">Keyboard shortcut to fill the current page: Ctrl+Shift+L (change it in the browser’s extension shortcut settings).</div>
    <button id="out" class="danger">Log out of this browser</button></div>`;
  document.getElementById('back').onclick = () => { ui.view = 'list'; render(); };
  document.getElementById('health').onclick = () => { ui.view = 'health'; render(); };
  document.getElementById('trash').onclick = () => { ui.view = 'trash'; render(); };
  document.getElementById('password').onclick = () => { ui.view = 'password'; render(); };
  document.getElementById('sharing').onclick = async () => {
    await chrome.tabs.create({ url: chrome.runtime.getURL('sharing/sharing.html') });
    window.close();
  };
  document.getElementById('backups').onclick = async () => {
    await chrome.tabs.create({ url: chrome.runtime.getURL('backup/backup.html') });
    window.close();
  };
  document.getElementById('import').onclick = async () => {
    await chrome.tabs.create({ url: chrome.runtime.getURL('import/import.html') });
    window.close();
  };
  const setup = async () => {
    const box = document.getElementById('quick');
    document.getElementById('qerr').textContent = '';
    box.disabled = true;
    try {
      await quickSetup(st);
      box.checked = true;
      toast('Passkey unlock is on');
      if (QUICK_SETUP) setTimeout(() => window.close(), 1200);
    } catch (err) {
      box.checked = false;
      if (err.name === 'SecurityError') document.getElementById('qerr').textContent = TOO_OLD;
      else if (err.name !== 'NotAllowedError' && err.name !== 'AbortError') document.getElementById('qerr').textContent = err.message;
    } finally {
      box.disabled = false;
    }
  };
  document.getElementById('quick').onchange = async (e) => {
    if (!e.target.checked) return call('quickUnlockOff').then(() => toast('Passkey unlock is off'));
    // Firefox would close this popup when the passkey dialog opens: set up in a storii window instead.
    if (FIREFOX && !IN_WINDOW) return openWindow('&setup=quick');
    setup();
  };
  if (QUICK_SETUP && !(await call('quickUnlockInfo'))) setup();
  document.getElementById('lock').onchange = (e) => call('settings', { set: { lockMinutes: Number(e.target.value) } }).then(() => toast('Saved'));
  document.getElementById('out').onclick = async () => {
    if (!confirm('Log out? The local copy of the vault is removed from this browser.')) return;
    await call('logout');
    ui.view = 'list';
    render();
  };
}

render();
