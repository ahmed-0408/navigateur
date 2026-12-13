// Audit de sécurité (note /100) et identification probable du serveur.
// Analyse passive : on lit les en-têtes déjà reçus, et on n'envoie que des requêtes normales (HEAD, GET, OPTIONS).
const crypto = require('crypto');
const { rawHttp } = require('./inspector');

// headers : { nom en minuscules: [valeurs] } ; requests : journal réseau de la page.
function securityAudit({ url, headers, requests = [], redirectsToHttps = null, mixedWarnings = [] }) {
  const h = (n) => headers[n]?.join(', ') || '';
  const isHttps = url.startsWith('https:');
  const checks = [];
  const add = (title, max, level, explain, fix = '') =>
    checks.push({ title, max, level, explain, fix, points: level === 'ok' ? max : level === 'warn' ? Math.round(max / 2) : 0 });

  // 1. HTTPS (15)
  if (isHttps) add('HTTPS', 15, 'ok', 'La page est chiffrée par TLS : personne sur le réseau ne peut la lire ni la modifier.');
  else add('HTTPS', 15, 'bad', 'La page circule en clair : le Wi-Fi public, le FAI ou un proxy peuvent lire et modifier le contenu.', 'Installer un certificat (Let\'s Encrypt / certbot) et servir le site en HTTPS');

  // 2. Redirection HTTP -> HTTPS (10)
  if (redirectsToHttps === true) add('Redirection HTTP → HTTPS', 10, 'ok', 'http:// renvoie un 301/308 vers https://.');
  else if (redirectsToHttps === null && isHttps) add('Redirection HTTP → HTTPS', 10, 'warn', 'Impossible de vérifier : le port 80 ne répond pas (pas de HTTP du tout, ce qui est acceptable).');
  else add('Redirection HTTP → HTTPS', 10, 'bad', 'La version http:// du site reste accessible sans redirection.', 'nginx : return 301 https://$host$request_uri;');

  // 3. HSTS (15)
  const hsts = h('strict-transport-security');
  const maxAge = Number(/max-age=(\d+)/i.exec(hsts)?.[1] || 0);
  if (!isHttps) add('HSTS', 15, 'bad', 'HSTS ne peut exister qu\'en HTTPS.', 'Passer en HTTPS puis ajouter Strict-Transport-Security');
  else if (maxAge >= 15552000) add('HSTS', 15, 'ok', `Le navigateur forcera HTTPS pendant ${Math.round(maxAge / 86400)} jours (protège contre le SSL stripping).`);
  else if (hsts) add('HSTS', 15, 'warn', `max-age trop court (${maxAge} s) : il faut au moins 6 mois.`, 'Strict-Transport-Security: max-age=31536000; includeSubDomains');
  else add('HSTS', 15, 'bad', 'Sans HSTS, un attaquant peut intercepter la première visite en http:// (SSL stripping).', 'Strict-Transport-Security: max-age=31536000; includeSubDomains');

  // 4. CSP (15)
  const csp = h('content-security-policy');
  // Contre le XSS, seule compte la directive des scripts (script-src, sinon default-src).
  // "*" seul = toute source (mauvais) ; *.exemple.com reste une liste blanche acceptable.
  const directive = (n) => csp.split(';').map((d) => d.trim()).find((d) => d.toLowerCase().startsWith(n + ' ')) || '';
  const scriptSrc = directive('script-src') || directive('default-src');
  if (!csp) add('Content-Security-Policy', 15, 'bad', 'Aucune liste blanche des sources de scripts : une faille XSS peut exécuter n\'importe quel script.', 'Content-Security-Policy: default-src \'self\'');
  else if (!scriptSrc || /'unsafe-inline'|'unsafe-eval'|(^|\s)\*(\s|$)/.test(scriptSrc)) add('Content-Security-Policy', 15, 'warn', `CSP présente mais permissive pour les scripts (${scriptSrc || 'pas de script-src ni default-src'}) : la protection XSS est affaiblie.`, 'script-src \'self\' (remplacer unsafe-inline par des nonces ou des hash)');
  else add('Content-Security-Policy', 15, 'ok', 'CSP stricte : seules les sources autorisées peuvent charger du code.');

  // 5. Anti-clickjacking (10)
  if (/^(deny|sameorigin)$/i.test(h('x-frame-options')) || /frame-ancestors/i.test(csp)) add('Protection clickjacking', 10, 'ok', 'La page ne peut pas être affichée dans une iframe d\'un autre site.');
  else add('Protection clickjacking', 10, 'bad', 'Un site piégé peut afficher cette page dans une iframe invisible et faire cliquer l\'utilisateur.', 'X-Frame-Options: DENY (ou CSP frame-ancestors \'none\')');

  // 6. X-Content-Type-Options (5)
  if (/nosniff/i.test(h('x-content-type-options'))) add('X-Content-Type-Options', 5, 'ok', 'Le navigateur respecte le Content-Type et ne « devine » pas le type d\'un fichier.');
  else add('X-Content-Type-Options', 5, 'bad', 'Le navigateur peut interpréter un fichier texte comme un script (MIME sniffing).', 'X-Content-Type-Options: nosniff');

  // 7. Referrer-Policy (5)
  if (h('referrer-policy')) add('Referrer-Policy', 5, 'ok', `Politique définie (${h('referrer-policy')}) : l\'URL complète ne fuit pas vers les autres sites.`);
  else add('Referrer-Policy', 5, 'warn', 'Non définie : le navigateur applique sa valeur par défaut, mais mieux vaut l\'imposer.', 'Referrer-Policy: strict-origin-when-cross-origin');

  // 8. Permissions-Policy (5)
  if (h('permissions-policy')) add('Permissions-Policy', 5, 'ok', 'Les API sensibles (caméra, micro, géolocalisation) sont restreintes.');
  else add('Permissions-Policy', 5, 'warn', 'Aucune restriction des API sensibles pour la page et ses iframes.', 'Permissions-Policy: camera=(), microphone=(), geolocation=()');

  // 9. Cookies (10)
  const cookies = [...(headers['set-cookie'] || []), ...requests.flatMap((r) => r.responseHeaders?.['set-cookie'] || [])];
  const weak = [...new Set(cookies)].map((c) => {
    const missing = [];
    if (isHttps && !/;\s*secure/i.test(c)) missing.push('Secure');
    if (!/;\s*httponly/i.test(c)) missing.push('HttpOnly');
    if (!/;\s*samesite/i.test(c)) missing.push('SameSite');
    return missing.length ? `${c.split('=')[0]} (sans ${missing.join(', ')})` : null;
  }).filter(Boolean);
  if (!cookies.length) add('Cookies', 10, 'ok', 'Aucun cookie posé par cette page.');
  else if (!weak.length) add('Cookies', 10, 'ok', `${cookies.length} cookie(s), tous avec Secure, HttpOnly et SameSite.`);
  else add('Cookies', 10, weak.length < cookies.length ? 'warn' : 'bad', `Cookies mal protégés : ${weak.join(' ; ')}. Sans HttpOnly, un script XSS peut les voler ; sans SameSite, risque CSRF.`, 'Set-Cookie: id=...; Secure; HttpOnly; SameSite=Lax');

  // 10. Fuite d'informations serveur (5)
  // "Server: nginx" seul est acceptable ; une version (chiffres) ou X-Powered-By en dit trop
  const leak = [/\d/.test(h('server')) && h('server'), h('x-powered-by'), h('x-aspnet-version')].filter(Boolean);
  if (!leak.length) add('Discrétion du serveur', 5, 'ok', 'Aucune version de logiciel n\'est annoncée.');
  else add('Discrétion du serveur', 5, 'bad', `Le serveur annonce : ${leak.join(', ')}. Un attaquant sait quelles failles connues (CVE) essayer.`, 'nginx : server_tokens off; / Express : app.disable(\'x-powered-by\')');

  // 11. Contenu mixte (5)
  // Ressources http:// vues sur le réseau + celles que Chromium a bloquées (message console "Mixed Content")
  const blocked = mixedWarnings.map((m) => /insecure \w+ '([^']+)'/.exec(m)?.[1]).filter(Boolean);
  const mixed = isHttps ? [...new Set([...requests.map((r) => r.url).filter((u) => u.startsWith('http:')), ...blocked])] : [];
  if (!isHttps) add('Contenu mixte', 5, 'ok', 'Sans objet : la page elle-même est en HTTP.');
  else if (!mixed.length) add('Contenu mixte', 5, 'ok', 'Toutes les ressources sont chargées en HTTPS.');
  else add('Contenu mixte', 5, 'bad', `${mixed.length} ressource(s) en http:// sur une page HTTPS (bloquées par le navigateur ou modifiables en route) : ${mixed.slice(0, 3).join(', ')}`, 'Charger toutes les ressources en https://');

  return { url, score: checks.reduce((s, c) => s + c.points, 0), checks };
}

// Vérifie si http://hôte/ redirige vers https:// (null = port 80 injoignable).
async function checkHttpsRedirect(url) {
  const u = new URL(url);
  try {
    const r = await rawHttp({ url: `http://${u.hostname}/`, method: 'HEAD' });
    const loc = r.headers.find(([k]) => k.toLowerCase() === 'location')?.[1] || '';
    return r.status >= 300 && r.status < 400 && loc.startsWith('https://');
  } catch { return null; }
}

// ---------- Identification du serveur ----------

const SIGNATURES = [
  ['nginx', /nginx/i], ['Apache httpd', /apache/i], ['Microsoft IIS', /microsoft-iis|asp\.net/i],
  ['Express (Node.js)', /express|Cannot (GET|HEAD|OPTIONS) \//], ['Vite (serveur de dev)', /\/@vite\/client/],
  ['LiteSpeed', /litespeed/i], ['Caddy', /caddy/i], ['Python (Gunicorn/Werkzeug/Uvicorn)', /gunicorn|werkzeug|uvicorn/i],
  ['Cloudflare (proxy/CDN)', /cloudflare|cf-ray/i], ['Varnish (cache)', /varnish/i], ['Vercel', /vercel/i],
];

// 3 requêtes normales : HEAD /, GET d'une page inexistante (page 404 par défaut), OPTIONS / (méthodes permises).
async function identifyServer(origin) {
  const probes = [];
  const probe = async (label, method, path) => {
    try { const r = await rawHttp({ url: origin + path, method }); probes.push({ label, head: r.head }); return r; } catch (e) { probes.push({ label, error: e.message }); return null; }
  };
  const home = await probe('HEAD /', 'HEAD', '/');
  const notFound = await probe('GET d\'une page inexistante', 'GET', '/introuvable-' + crypto.randomBytes(4).toString('hex'));
  const options = await probe('OPTIONS /', 'OPTIONS', '/');

  const clues = [];
  const votes = {};
  const look = (where, text) => {
    for (const [name, re] of SIGNATURES) if (re.test(text)) { votes[name] = (votes[name] || 0) + 1; clues.push(`${where} → ${name}`); }
  };
  for (const r of [home, notFound, options].filter(Boolean)) {
    for (const [k, v] of r.headers) {
      const n = k.toLowerCase();
      if (['server', 'x-powered-by', 'via', 'x-aspnet-version'].includes(n)) look(`En-tête ${k}: ${v}`, v);
      if (n === 'cf-ray') look('En-tête cf-ray', 'cf-ray');
      if (n === 'x-vercel-id') look('En-tête x-vercel-id', 'vercel');
    }
  }
  if (notFound) {
    clues.push(`Page inexistante → statut ${notFound.status} (${notFound.status === 200 ? 'application monopage : tout renvoie index.html' : 'page d\'erreur du serveur'})`);
    look('Contenu de la page 404', notFound.body.slice(0, 3000));
  }
  const allow = options?.headers.find(([k]) => k.toLowerCase() === 'allow')?.[1];
  if (options) clues.push(`OPTIONS → ${options.status}${allow ? `, méthodes permises : ${allow}` : ', pas d\'en-tête Allow'}`);

  const best = Object.entries(votes).sort((a, b) => b[1] - a[1]).map(([n]) => n);
  const guess = best.length ? best.join(' + ') : 'Inconnu (le serveur masque son identité : c\'est une bonne pratique)';
  return { guess, clues: [...new Set(clues)], probes };
}

module.exports = { securityAudit, checkHttpsRedirect, identifyServer };
