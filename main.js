// Processus principal : fenêtre, onglets (WebContentsView), raccourcis, IPC.
const { app, BrowserWindow, WebContentsView, ipcMain, Menu, session, protocol, nativeTheme } = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { toUrl, homePage, errorPage } = require('./pages');
const insp = require('./inspector');
const audit = require('./audit');

// nav:// doit être déclaré avant 'ready' ; "standard" = se comporte comme http (URL avec hôte)
protocol.registerSchemesAsPrivileged([{ scheme: 'nav', privileges: { standard: true, secure: true } }]);

const HOME = 'nav://home/';
let win;              // la fenêtre principale (elle affiche l'interface renderer/index.html)
let webSession;       // session des pages web, séparée de celle de l'interface
const tabs = new Map(); // id (= webContents.id) -> { view, favicon }
let activeId = null;
let viewBounds = { x: 0, y: 0, width: 800, height: 600 }; // zone libre envoyée par l'interface
const allowedHosts = new Set();   // hôtes au certificat invalide acceptés par l'utilisateur (cette session)
const proceedTokens = new Map();  // jeton à usage unique -> URL, pour « Continuer quand même »

// ---------- Stockage local (favoris, historique, thème) dans un fichier JSON ----------

let dataFile;
let data = { bookmarks: [], history: [], theme: 'system' };

function loadData() {
  dataFile = path.join(app.getPath('userData'), 'data.json');
  try { data = { ...data, ...JSON.parse(fs.readFileSync(dataFile, 'utf8')) }; } catch { /* premier lancement */ }
}
const saveData = () => fs.writeFileSync(dataFile, JSON.stringify(data, null, 2));

function addHistory(url, title) {
  if (!/^https?:/.test(url)) return;
  data.history.unshift({ url, title, time: Date.now() });
  data.history.length = Math.min(data.history.length, 1000);
  saveData();
}

// ---------- Fenêtre ----------

function createWindow() {
  win = new BrowserWindow({
    width: 1280, height: 800, minWidth: 600, minHeight: 400,
    title: 'Navigateur',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
    },
  });
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  win.webContents.on('before-input-event', onKey);
  win.webContents.once('did-finish-load', () => createTab(HOME));
}

// ---------- Onglets ----------

function createTab(url) {
  const view = new WebContentsView({
    webPreferences: { session: webSession, sandbox: true, contextIsolation: true, nodeIntegration: false },
  });
  const wc = view.webContents;
  const tab = { view, favicon: null, mixed: [] };
  tabs.set(wc.id, tab);
  win.contentView.addChildView(view);
  wireTab(wc, tab);
  activateTab(wc.id);
  load(wc, url);
  return wc.id;
}

// Abonne l'onglet aux événements utiles pour mettre à jour l'interface.
function wireTab(wc, tab) {
  const update = () => sendTab(wc.id);
  for (const ev of ['page-title-updated', 'did-start-loading', 'did-stop-loading', 'did-navigate', 'did-navigate-in-page']) {
    wc.on(ev, update);
  }
  wc.on('page-favicon-updated', (_e, icons) => { tab.favicon = icons[0] || null; update(); });
  wc.on('did-start-navigation', (d) => { if (d.isMainFrame && !d.isSameDocument) { tab.favicon = null; tab.mixed = []; } });
  // Le contenu mixte bloqué n'atteint jamais le réseau : Chromium le signale seulement dans la console
  wc.on('console-message', (e) => { if (/Mixed Content/.test(e.message)) tab.mixed.push(e.message); });
  wc.on('before-input-event', onKey);
  // Historique : seulement les pages qui ont reçu une vraie réponse HTTP (code > 0), pas les échecs
  wc.on('did-navigate', (_e, url, httpCode) => { if (httpCode > 0) addHistory(url, url); });
  wc.on('page-title-updated', (_e, title) => {
    const last = data.history[0];
    if (last && last.url === wc.getURL()) { last.title = title; saveData(); }
  });
  wc.on('did-fail-load', (_e, code, desc, url, isMainFrame) => {
    if (isMainFrame && code !== -3) showError(wc, code, desc, url); // -3 = navigation annulée, pas une erreur
  });
  // Le bouton « Continuer quand même » de la page d'erreur : on vérifie le jeton
  wc.on('will-navigate', (e) => {
    if (!e.url.startsWith('nav://proceed')) return;
    e.preventDefault();
    const url = proceedTokens.get(new URL(e.url).searchParams.get('token'));
    if (!url) return;
    proceedTokens.clear();
    allowedHosts.add(new URL(url).host);
    load(wc, url);
  });
  // Les liens target=_blank et window.open ouvrent un nouvel onglet (http/https seulement)
  wc.setWindowOpenHandler(({ url }) => {
    if (/^https?:/.test(url)) createTab(url);
    return { action: 'deny' };
  });
}

function activateTab(id) {
  if (!tabs.has(id)) return;
  activeId = id;
  for (const [tid, t] of tabs) t.view.setVisible(tid === id);
  tabs.get(id).view.setBounds(viewBounds);
  win.webContents.send('tab:active', id);
}

function closeTab(id) {
  const tab = tabs.get(id);
  if (!tab) return;
  win.contentView.removeChildView(tab.view);
  tab.view.webContents.close();
  tabs.delete(id);
  netLog.delete(id);
  win.webContents.send('tab:closed', id);
  if (tabs.size === 0) createTab(HOME);
  else if (id === activeId) activateTab([...tabs.keys()].pop());
}

// Affiche la page d'erreur pédagogique ; les erreurs de certificat (-200 à -299) offrent de continuer.
function showError(wc, code, desc, url) {
  const q = new URLSearchParams({ code, desc, url });
  if (code <= -200 && code > -300) {
    const token = crypto.randomUUID();
    proceedTokens.set(token, url);
    q.set('token', token);
  }
  load(wc, 'nav://error/?' + q);
}

// Infos d'un onglet envoyées à l'interface.
function tabInfo(id) {
  const tab = tabs.get(id);
  const wc = tab.view.webContents;
  const url = wc.getURL();
  return {
    id, url: displayUrl(url), realUrl: url,
    title: wc.getTitle() || url, favicon: tab.favicon,
    loading: wc.isLoading(),
    canGoBack: wc.navigationHistory.canGoBack(),
    canGoForward: wc.navigationHistory.canGoForward(),
    security: securityOf(url),
    bookmarked: data.bookmarks.some((b) => b.url === url),
  };
}

// Ce qu'on affiche dans la barre d'adresse (rien pour l'accueil).
function displayUrl(url) {
  if (url.startsWith('nav://home')) return '';
  if (url.startsWith('nav://error')) return new URL(url).searchParams.get('url');
  return url;
}

// Niveau de sécurité affiché à gauche de la barre d'adresse.
function securityOf(url) {
  if (url.startsWith('https:')) return allowedHosts.has(new URL(url).host) ? 'danger' : 'secure';
  if (url.startsWith('nav://error')) {
    const code = Number(new URL(url).searchParams.get('code'));
    if (code <= -200 && code > -300) return 'danger'; // -200 à -299 = erreurs de certificat
  }
  if (url.startsWith('http:')) return 'insecure';
  return 'internal';
}

function sendTab(id) {
  if (tabs.has(id) && !win.isDestroyed()) win.webContents.send('tab:update', tabInfo(id));
}

const activeWc = () => tabs.get(activeId)?.view.webContents;
// loadURL rejette sa promesse si la page échoue ; l'échec est déjà géré par 'did-fail-load'
const load = (wc, url) => wc?.loadURL(url).catch(() => {});

// ---------- Raccourcis clavier ----------
// before-input-event reçoit les touches même quand le focus est dans la page web.

function onKey(event, input) {
  if (input.type !== 'keyDown') return;
  const k = input.key.toLowerCase();
  let action = null;
  if (input.control && k === 't') action = 'new-tab';
  else if (input.control && k === 'w') action = 'close-tab';
  else if (input.control && k === 'l') action = 'focus-address';
  else if ((input.control && k === 'r') || k === 'f5') action = 'reload';
  else if (input.control && k === 'tab') action = input.shift ? 'prev-tab' : 'next-tab';
  else if (k === 'f12') action = 'inspector';
  else if (input.alt && k === 'arrowleft') action = 'back';
  else if (input.alt && k === 'arrowright') action = 'forward';
  if (!action) return;
  event.preventDefault();
  // Pour taper dans la barre d'adresse, le focus doit revenir à l'interface
  if (action === 'new-tab' || action === 'focus-address') win.webContents.focus();
  win.webContents.send('shortcut', action);
}

// ---------- IPC (appels depuis l'interface) ----------

function registerIpc() {
  ipcMain.on('view:bounds', (_e, r) => {
    viewBounds = { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) };
    tabs.get(activeId)?.view.setBounds(viewBounds);
  });
  ipcMain.handle('tab:new', (_e, text) => createTab(text ? toUrl(text) : HOME));
  ipcMain.handle('tab:close', (_e, id) => closeTab(id));
  ipcMain.handle('tab:activate', (_e, id) => activateTab(id));
  ipcMain.handle('tab:navigate', (_e, text) => load(activeWc(), toUrl(text)));
  ipcMain.handle('nav:back', () => activeWc()?.navigationHistory.goBack());
  ipcMain.handle('nav:forward', () => activeWc()?.navigationHistory.goForward());
  // Sur une page d'erreur, recharger = réessayer l'URL d'origine
  ipcMain.handle('nav:reload', () => {
    const wc = activeWc();
    if (wc?.getURL().startsWith('nav://error')) load(wc, toUrl(displayUrl(wc.getURL())));
    else wc?.reload();
  });
  ipcMain.handle('nav:stop', () => activeWc()?.stop());
  ipcMain.handle('nav:home', () => load(activeWc(), HOME));

  ipcMain.handle('bookmark:list', () => data.bookmarks);
  ipcMain.handle('bookmark:toggle', (_e, id) => {
    const wc = tabs.get(id)?.view.webContents;
    const url = wc?.getURL();
    if (!url || !/^https?:/.test(url)) return;
    const i = data.bookmarks.findIndex((b) => b.url === url);
    if (i >= 0) data.bookmarks.splice(i, 1);
    else data.bookmarks.push({ url, title: wc.getTitle() });
    saveData();
    sendTab(id);
  });
  ipcMain.handle('bookmark:remove', (_e, url) => {
    data.bookmarks = data.bookmarks.filter((b) => b.url !== url);
    saveData();
    tabs.forEach((_t, id) => sendTab(id));
  });
  ipcMain.handle('history:list', () => data.history);
  ipcMain.handle('history:clear', () => { data.history = []; saveData(); });
  ipcMain.handle('theme:get', () => data.theme);
  ipcMain.handle('net:list', (_e, id) => netLog.get(id) || []);
  ipcMain.handle('insp:dns', (_e, host) => insp.dnsInfo(host));
  ipcMain.handle('insp:dnsRaw', (_e, host, type, server) => insp.dnsRaw(host, type, server));
  ipcMain.handle('insp:tls', (_e, host, port) => insp.tlsInfo(host, port));
  ipcMain.handle('insp:http', (_e, opts) => insp.rawHttp(opts));
  ipcMain.handle('insp:audit', (_e, id) => runAudit(id));
  ipcMain.handle('insp:server', (_e, origin) => audit.identifyServer(origin));
  ipcMain.handle('storage:info', (_e, id) => storageInfo(id));
  ipcMain.handle('storage:clearCookies', (_e, id) => clearSiteCookies(id));
  ipcMain.handle('storage:clearCache', () => webSession.clearCache());
  ipcMain.handle('theme:set', (_e, t) => { nativeTheme.themeSource = data.theme = t; saveData(); });
}

// ---------- Stockage : cookies et cache HTTP (onglet Stockage de l'inspecteur) ----------
// Chromium les garde dans la session persist:web ; on les lit par son API, sans toucher aux fichiers.

function pageUrlOf(id) {
  const url = tabs.get(id)?.view.webContents.getURL() || '';
  if (!/^https?:/.test(url)) throw new Error('Ouvrez une page web pour voir son stockage');
  return url;
}

async function storageInfo(id) {
  const url = pageUrlOf(id);
  const requests = netLog.get(id) || [];
  return {
    url,
    cookies: await webSession.cookies.get({ url }), // les cookies que le navigateur enverrait à cette URL
    cacheSize: await webSession.getCacheSize(),     // taille totale du cache HTTP, tous sites confondus
    requestCount: requests.length,
    fromCache: requests.filter((r) => r.fromCache).map((r) => r.url),
  };
}

async function clearSiteCookies(id) {
  const url = pageUrlOf(id);
  const cookies = await webSession.cookies.get({ url });
  await Promise.all(cookies.map((c) => webSession.cookies.remove(url, c.name)));
}

// Certificat invalide : refusé par défaut (=> page d'erreur), accepté seulement si l'utilisateur a choisi de continuer.
app.on('certificate-error', (event, _wc, url, _error, _cert, callback) => {
  if (allowedHosts.has(new URL(url).host)) {
    event.preventDefault();
    callback(true);
  } else callback(false);
});

// ---------- Journal réseau (onglet Réseau de l'inspecteur) ----------
// Chromium fait les vraies requêtes ; webRequest nous laisse observer chaque étape.

const netLog = new Map();  // id d'onglet -> liste des requêtes terminées
const pending = new Map(); // id de requête -> requête en cours

const lowerKeys = (h = {}) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), [].concat(v)]));

function startEntry(d) {
  pending.set(d.id, { method: d.method, url: d.url, type: d.resourceType, start: Date.now(), tabId: d.webContentsId });
}

function finishEntry(d, extra) {
  const e = pending.get(d.id);
  if (!e || !tabs.has(e.tabId)) return;
  pending.delete(d.id);
  Object.assign(e, extra, { duration: Date.now() - e.start, ip: d.ip });
  if (e.responseHeaders) e.size = Number(e.responseHeaders['content-length']?.[0]) || null;
  const log = netLog.get(e.tabId) || [];
  if (log.length < 2000) log.push(e);
  netLog.set(e.tabId, log);
  win.webContents.send('net:entry', e);
}

function watchNetwork() {
  const wr = webSession.webRequest;
  wr.onBeforeRequest((d, cb) => {
    if (/^(https?|wss?):/.test(d.url)) { // on ignore les pages internes nav:// (sinon la page d'erreur effacerait le journal)
      if (d.resourceType === 'mainFrame' && d.webContentsId) netLog.set(d.webContentsId, []); // nouvelle page : on repart de zéro
      startEntry(d);
    }
    cb({});
  });
  wr.onSendHeaders((d) => { const e = pending.get(d.id); if (e) e.requestHeaders = d.requestHeaders; });
  // Une redirection (ex. 301 HTTP -> HTTPS) devient une ligne à part, puis la requête continue vers la nouvelle URL
  wr.onBeforeRedirect((d) => {
    finishEntry(d, { status: d.statusCode, responseHeaders: lowerKeys(d.responseHeaders), redirect: d.redirectURL });
    startEntry({ ...d, url: d.redirectURL });
  });
  wr.onCompleted((d) => finishEntry(d, { status: d.statusCode, responseHeaders: lowerKeys(d.responseHeaders), fromCache: d.fromCache }));
  wr.onErrorOccurred((d) => finishEntry(d, { error: d.error }));
}

// Audit de sécurité de la page de l'onglet : en-têtes du document principal (journal réseau)
// ou, à défaut, une requête HTTP brute ; plus le test de redirection HTTP -> HTTPS.
async function runAudit(id) {
  const url = tabs.get(id)?.view.webContents.getURL() || '';
  if (!/^https?:/.test(url)) throw new Error('Ouvrez une page web pour l\'auditer');
  const requests = netLog.get(id) || [];
  const main = requests.findLast((r) => r.type === 'mainFrame' && r.url === url && r.responseHeaders);
  let headers = main?.responseHeaders;
  if (!headers) {
    const r = await insp.rawHttp({ url });
    headers = {};
    for (const [k, v] of r.headers) (headers[k.toLowerCase()] ||= []).push(v);
  }
  const redirectsToHttps = url.startsWith('https:') ? await audit.checkHttpsRedirect(url) : false;
  return audit.securityAudit({ url, headers, requests, redirectsToHttps, mixedWarnings: tabs.get(id).mixed });
}

// ---------- Pages internes nav:// ----------

function handleNav(req) {
  const u = new URL(req.url);
  // Les pages internes n'ont aucun script : la CSP l'interdit, même si une URL piégée tentait d'en injecter
  const html = (body) => new Response(body, { headers: { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" } });
  if (u.hostname === 'home') return html(homePage(data.bookmarks));
  if (u.hostname === 'error') {
    const q = u.searchParams;
    return html(errorPage(q.get('code'), q.get('desc'), q.get('url'), q.get('token')));
  }
  return new Response('Page interne inconnue', { status: 404 });
}

// ---------- Démarrage ----------

app.whenReady().then(() => {
  Menu.setApplicationMenu(null); // le menu par défaut capturerait Ctrl+R / Ctrl+W
  loadData();
  nativeTheme.themeSource = data.theme;
  webSession = session.fromPartition('persist:web');
  webSession.protocol.handle('nav', handleNav);
  watchNetwork();
  registerIpc();
  createWindow();
});

app.on('window-all-closed', () => app.quit());
