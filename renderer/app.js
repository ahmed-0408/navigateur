// Interface : onglets, barre d'adresse, favoris, historique, ouverture du panneau latéral.
// Le processus principal possède les onglets ; ici on ne fait qu'afficher ce qu'il envoie.
const $ = (sel) => document.querySelector(sel);
const tabs = new Map(); // id -> infos envoyées par main.js (titre, url, favicon, sécurité...)
let order = [];          // ordre d'affichage des onglets
let activeId = null;
let panel = null;        // panneau latéral ouvert : 'bookmarks' | 'history' | 'inspector' | null

const SECURITY_LABEL = { secure: '', insecure: 'Non sécurisé', danger: 'Certificat invalide', internal: '' };

// Échappe le texte avant de l'insérer en HTML (les titres de pages viennent d'Internet).
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const active = () => tabs.get(activeId);

// ---------- Onglets ----------

function renderTabs() {
  $('#tabs').innerHTML = order.map((id) => {
    const t = tabs.get(id);
    const icon = t.favicon ? `<img src="${esc(t.favicon)}" alt="">` : '<span class="ph"></span>';
    return `<div class="tab ${id === activeId ? 'active' : ''} ${t.loading ? 'loading' : ''}" data-id="${id}" title="${esc(t.title)}">
      ${icon}<span class="title">${esc(t.title || 'Nouvel onglet')}</span>
      <button class="icon close" title="Fermer (Ctrl+W)"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>`;
  }).join('');
}

$('#tabs').addEventListener('click', (e) => {
  const el = e.target.closest('.tab');
  if (!el) return;
  const id = Number(el.dataset.id);
  if (e.target.closest('.close')) api.call('tab:close', id);
  else api.call('tab:activate', id);
});
// Clic molette = fermer l'onglet, comme dans Chrome
$('#tabs').addEventListener('auxclick', (e) => {
  const el = e.target.closest('.tab');
  if (el && e.button === 1) api.call('tab:close', Number(el.dataset.id));
});

// ---------- Barre d'outils ----------

function renderToolbar() {
  const t = active();
  if (!t) return;
  if (document.activeElement !== $('#url')) $('#url').value = t.url;
  $('#back').disabled = !t.canGoBack;
  $('#forward').disabled = !t.canGoForward;
  $('#reload').classList.toggle('loading', t.loading);
  $('#security').className = t.security;
  $('#security-label').textContent = SECURITY_LABEL[t.security];
  $('#star').classList.toggle('on', !!t.bookmarked);
  document.title = t.title || 'Navigateur';
}

$('#address').addEventListener('submit', (e) => {
  e.preventDefault();
  api.call('tab:navigate', $('#url').value);
  $('#url').blur();
});
$('#url').addEventListener('focus', () => $('#url').select());
$('#url').addEventListener('keydown', (e) => { if (e.key === 'Escape') { $('#url').value = active()?.url || ''; $('#url').blur(); } });
$('#back').onclick = () => api.call('nav:back');
$('#forward').onclick = () => api.call('nav:forward');
$('#reload').onclick = () => api.call(active()?.loading ? 'nav:stop' : 'nav:reload');
$('#home').onclick = () => api.call('nav:home');
$('#newtab').onclick = () => newTab();
$('#star').onclick = async () => { await api.call('bookmark:toggle', activeId); if (panel === 'bookmarks') renderPanel(); };
// Clic sur le cadenas : détails du certificat (TLS) ou audit de sécurité (HTTP)
$('#security').onclick = () => openPanel('inspector', active()?.url.startsWith('https:') ? 'tls' : 'security');

function newTab() {
  api.call('tab:new').then(() => $('#url').focus());
}

// ---------- Thème ----------

const THEMES = ['system', 'light', 'dark'];
$('#theme').onclick = async () => {
  const cur = await api.call('theme:get');
  const next = THEMES[(THEMES.indexOf(cur) + 1) % THEMES.length];
  await api.call('theme:set', next);
  $('#theme').title = 'Thème : ' + { system: 'système', light: 'clair', dark: 'sombre' }[next];
};

// ---------- Panneau latéral (favoris, historique, inspecteur) ----------

const PANEL_TITLE = { bookmarks: 'Favoris', history: 'Historique', inspector: 'Inspecteur' };

function openPanel(name, inspTab) {
  panel = panel === name && !inspTab ? null : name; // même bouton = fermer
  $('#side').hidden = !panel;
  $('#insp-tabs').hidden = panel !== 'inspector';
  document.querySelectorAll('.panel-btn').forEach((b) => b.classList.toggle('on', b.dataset.panel === panel));
  if (!panel) return;
  $('#side-title').textContent = PANEL_TITLE[panel];
  if (panel === 'inspector') Inspector.show(inspTab);
  else renderPanel();
}

document.querySelectorAll('.panel-btn').forEach((b) => (b.onclick = () => openPanel(b.dataset.panel)));
$('#side-close').onclick = () => openPanel(panel);

// Liste de liens (favoris ou historique) ; un clic ouvre la page dans l'onglet actif.
function linkList(items, removable) {
  if (!items.length) return '<p class="muted">Rien pour l\'instant.</p>';
  return '<ul class="list">' + items.map((it) => `<li data-url="${esc(it.url)}">
    <div class="t"><b>${esc(it.title || it.url)}</b><small>${esc(it.url)}${it.time ? ' · ' + new Date(it.time).toLocaleString('fr-FR') : ''}</small></div>
    ${removable ? '<button class="icon del" title="Supprimer"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button>' : ''}</li>`).join('') + '</ul>';
}

async function renderPanel() {
  const body = $('#side-body');
  if (panel === 'bookmarks') {
    body.innerHTML = linkList(await api.call('bookmark:list'), true);
  } else if (panel === 'history') {
    const items = await api.call('history:list');
    body.innerHTML = '<div class="row"><input id="hist-q" placeholder="Filtrer l\'historique"><button class="btn light" id="hist-clear">Effacer</button></div><div id="hist-list"></div>';
    const draw = () => {
      const q = $('#hist-q').value.toLowerCase();
      $('#hist-list').innerHTML = linkList(items.filter((h) => (h.title + h.url).toLowerCase().includes(q)), false);
    };
    $('#hist-q').oninput = draw;
    $('#hist-clear').onclick = async () => { await api.call('history:clear'); renderPanel(); };
    draw();
  }
}

$('#side-body').addEventListener('click', async (e) => {
  const li = e.target.closest('li[data-url]');
  if (!li || panel === 'inspector') return;
  if (e.target.closest('.del')) { await api.call('bookmark:remove', li.dataset.url); renderPanel(); }
  else api.call('tab:navigate', li.dataset.url);
});

// ---------- Messages du processus principal ----------

api.on('tab:update', (info) => {
  const isNew = !tabs.has(info.id);
  const prevUrl = tabs.get(info.id)?.realUrl;
  tabs.set(info.id, info);
  if (isNew) order.push(info.id);
  renderTabs();
  if (info.id === activeId) {
    renderToolbar();
    if (panel === 'inspector' && prevUrl !== info.realUrl) Inspector.show();
  }
});

api.on('tab:active', (id) => {
  activeId = id;
  if (!tabs.has(id)) return;
  renderTabs();
  renderToolbar();
  if (panel === 'inspector') Inspector.show();
});

api.on('tab:closed', (id) => {
  tabs.delete(id);
  order = order.filter((x) => x !== id);
  renderTabs();
});

// Raccourcis clavier : détectés par main.js (même quand la page web a le focus)
api.on('shortcut', (action) => {
  const i = order.indexOf(activeId);
  const go = (d) => api.call('tab:activate', order[(i + d + order.length) % order.length]);
  ({
    'new-tab': newTab,
    'close-tab': () => api.call('tab:close', activeId),
    'focus-address': () => $('#url').focus(),
    reload: () => api.call('nav:reload'),
    'next-tab': () => go(1),
    'prev-tab': () => go(-1),
    inspector: () => openPanel('inspector'),
    back: () => api.call('nav:back'),
    forward: () => api.call('nav:forward'),
  })[action]?.();
});

// La page web (WebContentsView) est posée par main.js exactement sur #viewport.
new ResizeObserver(() => {
  const r = $('#viewport').getBoundingClientRect();
  api.setBounds({ x: r.x, y: r.y, width: r.width, height: r.height });
}).observe($('#viewport'));
