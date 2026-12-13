// Panneau Inspecteur : Réseau, DNS, TLS, HTTP brut, Sécurité, Serveur, Stockage (cookies + cache).
// L'affichage est ici ; tout le travail réseau est fait dans le processus principal (inspector.js, audit.js).
const Inspector = (() => {
  let current = 'network';
  let selected = null;      // requête sélectionnée dans l'onglet Réseau
  const cache = new Map();  // résultats déjà calculés : "onglet|hôte" -> données
  const body = () => $('#side-body');

  // URL affichée : sur une page d'erreur c'est l'URL qui a échoué, qu'on veut justement analyser (DNS, TLS…)
  const pageUrl = () => { try { return new URL(active()?.url); } catch { return null; } };
  const isWeb = (u) => u && /^https?:$/.test(u.protocol);
  // Les erreurs IPC arrivent préfixées par Electron : on garde juste le message utile
  const errMsg = (e) => String(e.message || e).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
  const kv = (rows) => '<table>' + rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join('') + '</table>';
  const headersTable = (h) => kv(Object.entries(h || {}).map(([k, v]) => [k, esc([].concat(v).join('\n'))]));
  const fmtSize = (n) => (n == null ? '—' : n > 1048576 ? (n / 1048576).toFixed(1) + ' Mo' : n > 1024 ? (n / 1024).toFixed(1) + ' Ko' : n + ' o');
  const statusClass = (s) => (s >= 400 || !s ? 'bad' : s >= 300 ? 'warn' : 'ok');

  // Lance (ou réutilise) un calcul et affiche le résultat ; "Relancer" vide le cache.
  async function run(key, fn, render) {
    const out = $('#out');
    if (!cache.has(key)) {
      out.innerHTML = '<p class="muted">Analyse en cours…</p>';
      try { cache.set(key, { ok: await fn() }); } catch (e) { cache.set(key, { err: errMsg(e) }); }
    }
    if (!out.isConnected) return; // l'utilisateur a changé d'onglet ou de page entre-temps
    const r = cache.get(key);
    out.innerHTML = r.err ? `<div class="card bad">${esc(r.err)}</div>` : render(r.ok);
  }

  function toolbar(inputs, label = 'Analyser') {
    return `<form class="row" id="f">${inputs}<button class="btn">${label}</button></form><div id="out"></div>`;
  }

  // ---------- Réseau ----------

  function renderNetwork(list) {
    const rows = list.map((r, i) => {
      const u = new URL(r.url);
      const st = r.error ? `<span class="bad">${esc(r.error.replace('net::', ''))}</span>` : `<span class="${statusClass(r.status)}">${r.status}</span>`;
      return `<tr class="click" data-i="${i}"><td>${esc(r.method)}</td><td title="${esc(r.url)}">${esc(u.host + u.pathname).slice(0, 60)}</td>
        <td>${st}</td><td>${esc(r.type)}</td><td>${fmtSize(r.size)}</td><td>${r.duration} ms</td></tr>`;
    }).join('');
    const total = list.reduce((s, r) => s + (r.size || 0), 0);
    let html = `<p class="muted">${list.length} requêtes · ${fmtSize(total)} (Content-Length connus). Rechargez la page pour tout capturer.</p>
      <table class="net"><tr><th>Méth.</th><th>URL</th><th>Statut</th><th>Type</th><th>Taille</th><th>Durée</th></tr>${rows}</table>`;
    const r = list[selected];
    if (r) {
      html += `<div class="card" style="margin-top:12px"><h3>${esc(r.method)} ${esc(r.url)}</h3>
        ${kv([['Statut', r.error ? esc(r.error) : r.status], ['IP du serveur', esc(r.ip || '—')], ['Depuis le cache', r.fromCache ? 'oui' : 'non'], ['Redirigé vers', esc(r.redirect || '—')]])}
        <h3 style="margin-top:10px">En-têtes de requête</h3>${headersTable(r.requestHeaders)}
        <h3 style="margin-top:10px">En-têtes de réponse</h3>${headersTable(r.responseHeaders)}</div>`;
    }
    return html;
  }

  async function showNetwork() {
    const list = await api.call('net:list', activeId);
    if (current !== 'network') return;
    body().innerHTML = renderNetwork(list);
    body().querySelectorAll('tr[data-i]').forEach((tr) => (tr.onclick = () => { selected = Number(tr.dataset.i); showNetwork(); }));
  }

  // Nouvelles requêtes : on redessine au plus toutes les 300 ms
  let pendingDraw = null;
  api.on('net:entry', (e) => {
    if (e.tabId !== activeId || current !== 'network' || panel !== 'inspector' || pendingDraw) return;
    pendingDraw = setTimeout(() => { pendingDraw = null; showNetwork(); }, 300);
  });

  // ---------- DNS ----------

  function renderDns(d) {
    const rows = Object.entries(d.records).map(([type, r]) => {
      const vals = r.error ? `<span class="bad">${esc(r.error)}</span>` : r.values.length
        ? r.values.map((v) => esc(typeof v === 'string' ? v : v.address || `${v.priority} ${v.exchange}`) + (v.ttl != null ? ` <small class="muted">TTL ${v.ttl}s</small>` : '')).join('<br>')
        : '<span class="muted">aucun</span>';
      return `<tr><th>${type}</th><td>${vals}</td><td>${r.ms} ms</td></tr>`;
    }).join('');
    const lookup = Array.isArray(d.lookup) ? d.lookup.map((a) => `${esc(a.address)} (IPv${a.family})`).join('<br>') : `<span class="bad">${esc(d.lookup.error)}</span>`;
    return `<div class="card">${kv([['Serveur(s) DNS', esc(d.servers.join(', '))], ['Temps total', d.totalMs + ' ms'], ['getaddrinfo (système, fichier hosts)', lookup]])}</div>
      <div class="card"><h3>Enregistrements</h3><table>${rows}</table></div>`;
  }

  // Affiche le paquet en hexadécimal, 16 octets par ligne
  const hex = (h) => h.match(/.{1,32}/g).map((l) => l.match(/../g).join(' ')).join('\n');

  function renderDnsRaw(r) {
    const ans = r.answers.map((a) => `<tr><td>${esc(a.name)}</td><td>${a.type}</td><td>${a.ttl}s</td><td>${esc(a.data)}</td></tr>`).join('');
    return `<div class="card">${kv([['Serveur interrogé', esc(r.server) + ':53 (UDP)'], ['Temps', r.ms + ' ms'], ['RCODE', r.rcode + (r.rcode === 3 ? ' (NXDOMAIN : nom inexistant)' : r.rcode === 0 ? ' (NOERROR)' : '')], ['Récursion disponible (RA)', r.ra ? 'oui' : 'non']])}</div>
      <div class="card"><h3>Réponses</h3><table><tr><th>Nom</th><th>Type</th><th>TTL</th><th>Donnée</th></tr>${ans || '<tr><td colspan="4" class="muted">aucune</td></tr>'}</table></div>
      <div class="card"><h3>Requête envoyée (${r.queryHex.length / 2} octets)</h3><pre>${hex(r.queryHex)}</pre>
      <p class="muted">12 octets d'en-tête (ID, drapeaux RD=1, 1 question) puis le nom en labels (longueur + texte), type et classe.</p>
      <h3>Réponse reçue (${r.responseHex.length / 2} octets)</h3><pre>${hex(r.responseHex)}</pre></div>`;
  }

  function showDns(host) {
    body().innerHTML = toolbar(`<input id="h" value="${esc(host)}"><select id="ty"><option>A</option><option>AAAA</option><option>MX</option><option>NS</option><option>TXT</option><option>CNAME</option></select>`, 'module dns')
      .replace('</form>', '<button type="button" class="btn light" id="raw">Paquet UDP brut</button></form>');
    $('#f').onsubmit = (e) => { e.preventDefault(); cache.delete('dns|' + $('#h').value); showDns($('#h').value); };
    $('#raw').onclick = () => {
      const h = $('#h').value, ty = $('#ty').value;
      cache.delete(`dns|raw|${h}|${ty}`);
      run(`dns|raw|${h}|${ty}`, () => api.call('insp:dnsRaw', h, ty), renderDnsRaw);
    };
    run('dns|' + host, () => api.call('insp:dns', host), renderDns);
  }

  // ---------- TLS ----------

  const name = (o) => esc(o?.CN || o?.O || JSON.stringify(o));

  function renderTls(t) {
    const verdict = t.authorized ? '<span class="pill ok">Certificat approuvé</span>' : `<span class="pill bad">Non approuvé : ${esc(t.authorizationError)}</span>`;
    const alerts = t.alerts.length ? `<div class="card"><h3 class="bad">Alertes</h3><ul>${t.alerts.map((a) => `<li>${esc(a)}</li>`).join('')}</ul></div>` : '';
    const chain = t.chain.map((c, i) => `<div class="card"><h3>${i === 0 ? 'Certificat du site' : i === t.chain.length - 1 ? 'Racine' : 'Intermédiaire'} : ${name(c.subject)}</h3>
      ${kv([['Sujet', name(c.subject)], ['Émetteur', name(c.issuer)], ['Valide du', esc(c.validFrom)], ['Valide jusqu\'au', esc(c.validTo)],
        ['Clé', esc(c.key)], ['N° de série', esc(c.serial)], ['SHA-256', `<small>${esc(c.fingerprint256)}</small>`], ...(i === 0 ? [['SAN', esc(c.san)]] : [])])}</div>`).join('');
    return `<div class="card">${verdict}${kv([['Version', esc(t.protocol)], ['Suite de chiffrement', esc(t.cipher.standardName || t.cipher.name)],
      ['ALPN', esc(t.alpn) + (t.alpn === 'h2' ? ' (HTTP/2)' : '')], ['Poignée de main', t.ms + ' ms (TCP + TLS)']])}</div>${alerts}
      <p class="muted">Chaîne de confiance (${t.chain.length} certificats), du site vers la racine :</p>${chain}`;
  }

  function showTls(u) {
    const host = u.hostname, port = Number(u.port) || 443;
    body().innerHTML = toolbar(`<input id="h" value="${esc(host)}"><input id="p" value="${port}" style="max-width:70px">`);
    $('#f').onsubmit = (e) => { e.preventDefault(); const k = `tls|${$('#h').value}:${$('#p').value}`; cache.delete(k); go($('#h').value, Number($('#p').value)); };
    const go = (h, p) => run(`tls|${h}:${p}`, () => api.call('insp:tls', h, p), renderTls);
    go(host, port);
  }

  // ---------- HTTP brut ----------

  const PHASES = [['dns', 'DNS', '#8b5cf6'], ['tcp', 'TCP', '#f59e0b'], ['tls', 'TLS', '#ec4899'], ['ttfb', 'Attente (TTFB)', '#10b981'], ['download', 'Téléchargement', '#3b82f6']];

  function renderHttp(r) {
    const tm = r.timings;
    const bar = PHASES.filter(([k]) => tm[k] != null).map(([k, , c]) => `<span style="flex:${Math.max(tm[k], 1)};background:${c}" title="${k}"></span>`).join('');
    const legend = PHASES.filter(([k]) => tm[k] != null).map(([k, l, c]) => `<span style="color:${c}">■</span> ${l} ${tm[k]} ms`).join(' &nbsp; ');
    return `<div class="card"><span class="pill ${statusClass(r.status)}">${r.status} ${esc(r.reason)}</span>
      ${kv([['Connecté à', `${esc(r.address)}:${r.port}` + (r.tlsProtocol ? ` (${esc(r.tlsProtocol)})` : ' (TCP en clair)')], ['Délimitation du corps', esc(r.framing)], ['Corps', fmtSize(r.bodySize) + (r.complete ? '' : ' (lu jusqu\'à la fermeture)')], ['Total', tm.total + ' ms']])}
      <div class="bar">${bar}</div><small>${legend}</small></div>
      <div class="card"><h3>Requête brute envoyée</h3><pre>${esc(r.request.replace(/\r\n/g, '↵\n'))}</pre></div>
      <div class="card"><h3>Réponse brute (statut + en-têtes)</h3><pre>${esc(r.head.replace(/\r\n/g, '↵\n'))}</pre></div>
      <div class="card"><h3>Corps (décodé)</h3><pre>${esc(r.body.slice(0, 5000))}${r.body.length > 5000 ? '\n…' : ''}</pre></div>`;
  }

  function showHttp(u) {
    const methods = ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS'].map((m) => `<option>${m}</option>`).join('');
    body().innerHTML = `<form id="f">
      <div class="row"><select id="m" style="flex:none">${methods}</select><input id="u" value="${esc(u ? u.href : 'http://example.com/')}"></div>
      <textarea id="hd" rows="3" placeholder="En-têtes supplémentaires, un par ligne (ex. Accept-Language: fr)"></textarea>
      <textarea id="bd" rows="2" placeholder="Corps (POST/PUT)"></textarea>
      <div class="row" style="margin-top:6px"><button class="btn">Envoyer sur le socket</button>
      <span class="muted">net.connect / tls.connect, HTTP/1.1 écrit en texte</span></div></form><div id="out"></div>`;
    $('#f').onsubmit = (e) => {
      e.preventDefault();
      const opts = { url: $('#u').value, method: $('#m').value, headers: $('#hd').value, body: $('#bd').value };
      const k = 'http|' + Date.now(); // pas de cache : chaque envoi est une nouvelle requête
      run(k, () => api.call('insp:http', opts), renderHttp);
    };
  }

  // ---------- Sécurité ----------

  function renderAudit(a) {
    const color = a.score >= 80 ? 'ok' : a.score >= 50 ? 'warn' : 'bad';
    const checks = a.checks.map((c) => `<div class="card"><span class="pill ${c.level}">${c.level === 'ok' ? 'OK' : c.level === 'warn' ? 'À améliorer' : 'Problème'}</span>
      <b> ${esc(c.title)}</b> <small class="muted">(${c.points}/${c.max})</small><p style="margin:6px 0 0">${esc(c.explain)}</p>
      ${c.fix ? `<p style="margin:4px 0 0"><b>Correctif :</b> <code>${esc(c.fix)}</code></p>` : ''}</div>`).join('');
    return `<div class="card"><span class="score ${color}">${a.score}</span><span class="muted">/100</span> — ${esc(a.url)}</div>${checks}`;
  }

  // ---------- Serveur ----------

  function renderServer(s) {
    const clues = s.clues.map((c) => `<li>${esc(c)}</li>`).join('');
    return `<div class="card"><h3>Serveur probable : ${esc(s.guess)}</h3><ul>${clues}</ul></div>
      ${s.probes.map((p) => `<div class="card"><h3>${esc(p.label)}</h3><pre>${esc(p.head || p.error)}</pre></div>`).join('')}`;
  }

  function showPageTool(kind, u) {
    body().innerHTML = toolbar('', 'Relancer');
    const key = `${kind}|${u.href}`;
    $('#f').onsubmit = (e) => { e.preventDefault(); cache.delete(key); showPageTool(kind, u); };
    if (kind === 'security') run(key, () => api.call('insp:audit', activeId), renderAudit);
    else run(key, () => api.call('insp:server', u.origin), renderServer);
  }

  // ---------- Stockage : cookies et cache ----------

  const yes = (b, good = true) => (b ? `<span class="${good ? 'ok' : 'bad'}">oui</span>` : `<span class="${good ? 'bad' : 'ok'}">non</span>`);
  const SAMESITE = { strict: 'Strict', lax: 'Lax', no_restriction: '<span class="bad">None</span>', unspecified: '<span class="muted">non précisé (Lax)</span>' };

  function renderStorage(s) {
    const rows = s.cookies.map((c) => `<tr><td title="${esc(c.value)}"><b>${esc(c.name)}</b><br><small class="muted">${esc(c.value.slice(0, 24))}${c.value.length > 24 ? '…' : ''}</small></td>
      <td>${esc(c.domain)}${esc(c.path)}</td><td>${yes(c.secure)}</td><td>${yes(c.httpOnly)}</td><td>${SAMESITE[c.sameSite] || esc(c.sameSite)}</td>
      <td>${c.session ? 'fin de session' : new Date(c.expirationDate * 1000).toLocaleDateString('fr-FR')}</td></tr>`).join('');
    const cached = s.fromCache.map((u) => `<li title="${esc(u)}">${esc(new URL(u).pathname).slice(0, 60)}</li>`).join('');
    return `<div class="card"><h3>Cookies (${s.cookies.length})</h3>
      ${s.cookies.length ? `<table><tr><th>Nom</th><th>Domaine</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Expire</th></tr>${rows}</table>` : '<p class="muted">Aucun cookie pour ce site.</p>'}
      <p class="muted">Secure : envoyé seulement en HTTPS. HttpOnly : illisible par JavaScript (protège du vol par XSS). SameSite : pas envoyé depuis un autre site (protège du CSRF).</p>
      <button class="btn light" id="del-cookies">Supprimer les cookies de ce site</button></div>
      <div class="card"><h3>Cache HTTP</h3>${kv([['Taille totale du cache', fmtSize(s.cacheSize)], ['Requêtes de cette page servies par le cache', `${s.fromCache.length} / ${s.requestCount}`]])}
      ${cached ? `<ul>${cached}</ul>` : '<p class="muted">Rien depuis le cache : rechargez la page (Ctrl+R) pour voir le cache servir les images, CSS et scripts.</p>'}
      <p class="muted">Le serveur décide de ce qui est gardé et combien de temps avec Cache-Control, ETag et Last-Modified.</p>
      <button class="btn light" id="del-cache">Vider tout le cache</button></div>`;
  }

  async function showStorage() {
    body().innerHTML = toolbar('', 'Actualiser');
    $('#f').onsubmit = (e) => { e.preventDefault(); showStorage(); };
    await run('storage|' + Date.now(), () => api.call('storage:info', activeId), renderStorage); // toujours l'état actuel
    const act = (id, ch) => { const b = $(id); if (b) b.onclick = async () => { await api.call(ch, activeId); showStorage(); }; };
    act('#del-cookies', 'storage:clearCookies');
    act('#del-cache', 'storage:clearCache');
  }

  // ---------- Navigation entre les onglets de l'inspecteur ----------

  document.querySelectorAll('#insp-tabs button').forEach((b) => (b.onclick = () => show(b.dataset.t)));

  function show(tab) {
    if (tab) current = tab;
    if (tab === undefined) selected = null;
    document.querySelectorAll('#insp-tabs button').forEach((b) => b.classList.toggle('on', b.dataset.t === current));
    const u = pageUrl();
    if (current === 'network') return showNetwork();
    if (current === 'http') return showHttp(isWeb(u) ? u : null);
    if (!isWeb(u)) { body().innerHTML = '<p class="muted">Ouvrez une page web (http/https) pour l\'analyser.</p>'; return; }
    if (current === 'storage') showStorage();
    else if (current === 'dns') showDns(u.hostname.replace(/^\[|\]$/g, ''));
    else if (current === 'tls') u.protocol === 'https:' ? showTls(u) : (body().innerHTML = '<div class="card warn">Cette page est en HTTP : aucune couche TLS, tout circule en clair.</div>');
    else showPageTool(current, u);
  }

  return { show };
})();
