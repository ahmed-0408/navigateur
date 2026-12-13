// Outils réseau écrits à la main : DNS (module dns + paquet UDP construit à la main),
// TLS (tls.connect), et client HTTP/1.1 en texte brut sur un socket TCP (net / tls).
// Aucun fetch / axios / http.request ici. Ce fichier n'utilise pas Electron.
const dns = require('dns');
const net = require('net');
const tls = require('tls');
const dgram = require('dgram');
const crypto = require('crypto');

const now = () => performance.now();
const ms = (a, b) => (a == null || b == null ? null : Math.round(b - a));

// =================== DNS avec le module dns ===================

// Interroge le serveur DNS du système pour chaque type d'enregistrement.
async function dnsInfo(host) {
  const r = new dns.promises.Resolver({ timeout: 4000, tries: 1 });
  const ask = {
    A: () => r.resolve4(host, { ttl: true }),
    AAAA: () => r.resolve6(host, { ttl: true }),
    CNAME: () => r.resolveCname(host),
    MX: () => r.resolveMx(host),
    NS: () => r.resolveNs(host),
    TXT: async () => (await r.resolveTxt(host)).map((parts) => parts.join('')),
  };
  const records = {};
  const t0 = now();
  await Promise.all(Object.entries(ask).map(async ([type, fn]) => {
    const t = now();
    try { records[type] = { ms: ms(t, now()), values: await fn() }; } catch (e) {
      // ENODATA = le nom existe mais n'a pas ce type d'enregistrement : c'est normal (ex. CNAME sur un domaine racine)
      records[type] = { ms: ms(t, now()), values: [], error: e.code === 'ENODATA' ? null : e.code };
    }
  }));
  // getaddrinfo : ce qu'utilise le système (fichier hosts compris, ex. localhost)
  const lookup = await dns.promises.lookup(host, { all: true }).catch((e) => ({ error: e.code }));
  return { host, servers: r.getServers(), totalMs: ms(t0, now()), records, lookup };
}

// =================== DNS « à la main » : paquet UDP (RFC 1035) ===================

const TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 };
const TYPE_NAMES = Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k]));

// En-tête (12 octets) + question (nom en labels, type, classe IN).
function buildQuery(host, type, id) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);      // identifiant de la requête
  header.writeUInt16BE(0x0100, 2);  // drapeaux : RD=1 (récursion demandée)
  header.writeUInt16BE(1, 4);       // QDCOUNT = 1 question
  const labels = host.split('.').filter(Boolean).map((l) => {
    const b = Buffer.from(l, 'ascii');
    return Buffer.concat([Buffer.from([b.length]), b]); // "example" -> 07 'example'
  });
  const tail = Buffer.alloc(4);
  tail.writeUInt16BE(TYPES[type], 0); // QTYPE
  tail.writeUInt16BE(1, 2);           // QCLASS = IN (Internet)
  return Buffer.concat([header, ...labels, Buffer.from([0]), tail]);
}

// Lit un nom (avec compression : 2 bits à 1 = pointeur vers un nom déjà écrit). Renvoie [nom, offset suivant].
function readName(buf, off) {
  const parts = [];
  let next = null;
  for (let guard = 0; guard < 128; guard++) {
    const len = buf[off];
    if (len === 0) return [parts.join('.'), next ?? off + 1];
    if ((len & 0xc0) === 0xc0) { // pointeur de compression
      if (next === null) next = off + 2;
      off = ((len & 0x3f) << 8) | buf[off + 1];
    } else {
      parts.push(buf.toString('ascii', off + 1, off + 1 + len));
      off += len + 1;
    }
  }
  throw new Error('Nom DNS invalide (boucle de pointeurs)');
}

function readRdata(buf, type, off, len) {
  if (type === 1) return [...buf.subarray(off, off + 4)].join('.');
  if (type === 28) return Array.from({ length: 8 }, (_, i) => buf.readUInt16BE(off + 2 * i).toString(16)).join(':');
  if (type === 2 || type === 5) return readName(buf, off)[0];
  if (type === 15) return `${buf.readUInt16BE(off)} ${readName(buf, off + 2)[0]}`;
  if (type === 16) return buf.toString('utf8', off + 1, off + 1 + buf[off]);
  return buf.subarray(off, off + len).toString('hex');
}

function parseDnsResponse(buf) {
  const flags = buf.readUInt16BE(2);
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let off = 12;
  for (let i = 0; i < qd; i++) off = readName(buf, off)[1] + 4; // on saute la question (type + classe)
  const answers = [];
  for (let i = 0; i < an; i++) {
    const [name, o] = readName(buf, off);
    const type = buf.readUInt16BE(o);
    const ttl = buf.readUInt32BE(o + 4);
    const len = buf.readUInt16BE(o + 8);
    answers.push({ name, type: TYPE_NAMES[type] || type, ttl, data: readRdata(buf, type, o + 10, len) });
    off = o + 10 + len;
  }
  return { id: buf.readUInt16BE(0), rcode: flags & 0x0f, aa: !!(flags & 0x0400), ra: !!(flags & 0x0080), answers };
}

// Envoie la requête en UDP sur le port 53 et attend la réponse.
function dnsRaw(host, type = 'A', server) {
  server = server || dns.getServers().find((s) => net.isIPv4(s)) || '1.1.1.1';
  const id = crypto.randomInt(65536);
  const query = buildQuery(host, type, id);
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp4');
    const t0 = now();
    const done = (err, res) => { clearTimeout(timer); sock.close(); err ? reject(err) : resolve(res); };
    const timer = setTimeout(() => done(new Error(`Pas de réponse de ${server}:53 (UDP)`)), 3000);
    sock.on('error', (e) => done(e));
    sock.on('message', (msg) => {
      const res = parseDnsResponse(msg);
      if (res.id !== id) return; // pas notre réponse : on l'ignore
      done(null, { server, type, ms: ms(t0, now()), queryHex: query.toString('hex'), responseHex: msg.toString('hex'), ...res });
    });
    sock.send(query, 53, server);
  });
}

// =================== TLS / certificat ===================

function certSummary(c) {
  return {
    subject: c.subject, issuer: c.issuer, san: c.subjectaltname || '',
    validFrom: c.valid_from, validTo: c.valid_to,
    fingerprint256: c.fingerprint256, serial: c.serialNumber,
    key: c.asn1Curve ? `EC ${c.asn1Curve}` : c.bits ? `RSA ${c.bits} bits` : '?',
  };
}

// Analyse : on accepte volontairement un certificat invalide (rejectUnauthorized:false) pour pouvoir l'ÉTUDIER ;
// le résultat dit clairement s'il est approuvé (authorized) et pourquoi pas.
function tlsInfo(host, port = 443) {
  return new Promise((resolve, reject) => {
    const t0 = now();
    const s = tls.connect({
      host, port, servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'], timeout: 12000,
    }, () => {
      const peer = s.getPeerCertificate(true);
      const chain = [];
      const seen = new Set(); // la racine pointe vers elle-même : on s'arrête quand une empreinte revient
      for (let c = peer; c && c.fingerprint256 && !seen.has(c.fingerprint256); c = c.issuerCertificate) {
        seen.add(c.fingerprint256);
        chain.push(certSummary(c));
      }
      const res = {
        host, port, ms: ms(t0, now()), protocol: s.getProtocol(), cipher: s.getCipher(),
        alpn: s.alpnProtocol || 'aucun', authorized: s.authorized, authorizationError: s.authorizationError || null,
        chain, alerts: certAlerts(host, peer, s.authorizationError),
      };
      s.end();
      resolve(res);
    });
    s.on('error', reject);
    s.on('timeout', () => { s.destroy(); reject(new Error('Délai TLS dépassé')); });
  });
}

function certAlerts(host, peer, authError) {
  const alerts = [];
  const t = Date.now();
  if (t > new Date(peer.valid_to)) alerts.push(`Certificat expiré depuis le ${peer.valid_to}`);
  if (t < new Date(peer.valid_from)) alerts.push(`Certificat pas encore valide (début ${peer.valid_from})`);
  if (/SELF_SIGNED/.test(authError || '')) alerts.push('Certificat auto-signé : aucune autorité de confiance ne le garantit');
  if (!net.isIP(host)) {
    const idErr = tls.checkServerIdentity(host, peer);
    if (idErr) alerts.push(`Nom invalide : ${host} n'est pas dans le SAN du certificat`);
  }
  if (authError && !alerts.length) alerts.push(`Non approuvé : ${authError}`);
  const days = Math.round((new Date(peer.valid_to) - t) / 86400000);
  if (days >= 0 && days < 15) alerts.push(`Expire dans ${days} jour(s)`);
  return alerts;
}

// =================== HTTP/1.1 brut sur socket ===================

// Construit la requête texte. Host, User-Agent et Connection: close sont ajoutés s'ils manquent.
function buildRequest(u, method, headersText = '', body = '') {
  const extra = headersText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const has = (n) => extra.some((l) => l.toLowerCase().startsWith(n.toLowerCase() + ':'));
  const lines = [`${method} ${u.pathname}${u.search} HTTP/1.1`];
  if (!has('Host')) lines.push(`Host: ${u.host}`); // u.host contient le port s'il n'est pas celui par défaut
  if (!has('User-Agent')) lines.push('User-Agent: NavigateurInspecteur/1.0');
  if (!has('Accept')) lines.push('Accept: */*');
  lines.push(...extra);
  if (body && !has('Content-Length')) lines.push(`Content-Length: ${Buffer.byteLength(body)}`);
  if (!has('Connection')) lines.push('Connection: close');
  return lines.join('\r\n') + '\r\n\r\n' + body;
}

// Décode un corps "Transfer-Encoding: chunked" : <taille hexa>[;extension]\r\n<données>\r\n ... 0\r\n[trailers]\r\n
function decodeChunked(buf) {
  const parts = [];
  const sizes = [];
  let off = 0;
  for (;;) {
    const eol = buf.indexOf('\r\n', off);
    if (eol < 0) return { body: Buffer.concat(parts), sizes, complete: false };
    const size = parseInt(buf.toString('latin1', off, eol).split(';')[0].trim(), 16);
    if (Number.isNaN(size)) throw new Error('Taille de morceau (chunk) invalide');
    if (size === 0) {
      // Fin : soit "\r\n" tout de suite, soit des en-têtes de fin (trailers) puis une ligne vide
      const rest = buf.subarray(eol + 2);
      const complete = rest.subarray(0, 2).toString() === '\r\n' || rest.indexOf('\r\n\r\n') >= 0;
      return { body: Buffer.concat(parts), sizes, complete };
    }
    if (eol + 2 + size + 2 > buf.length) return { body: Buffer.concat(parts), sizes, complete: false };
    parts.push(buf.subarray(eol + 2, eol + 2 + size));
    sizes.push(size);
    off = eol + 2 + size + 2;
  }
}

// Découpe la réponse brute : ligne de statut, en-têtes, puis corps selon la façon dont il est délimité.
function parseHttpResponse(buf, method) {
  const sep = buf.indexOf('\r\n\r\n');
  if (sep < 0) return null; // en-têtes pas encore complets
  const head = buf.toString('latin1', 0, sep);
  const [statusLine, ...lines] = head.split('\r\n');
  const m = statusLine.match(/^HTTP\/(\d(?:\.\d)?) (\d{3})(?: (.*))?$/);
  if (!m) throw new Error('Réponse non HTTP : ' + statusLine.slice(0, 80));
  const headers = lines.map((l) => { const i = l.indexOf(':'); return [l.slice(0, i).trim(), l.slice(i + 1).trim()]; });
  const get = (n) => headers.find(([k]) => k.toLowerCase() === n)?.[1];
  const status = Number(m[2]);
  const rest = buf.subarray(sep + 4);
  let res;
  if (method === 'HEAD' || status < 200 || status === 204 || status === 304) {
    res = { body: Buffer.alloc(0), complete: true, framing: 'pas de corps (HEAD, 1xx, 204 ou 304)' };
  } else if (/chunked/i.test(get('transfer-encoding') || '')) {
    const c = decodeChunked(rest);
    res = { body: c.body, complete: c.complete, framing: `chunked : ${c.sizes.length} morceau(x) [${c.sizes.join(', ')}] octets` };
  } else if (get('content-length') != null) {
    const n = Number(get('content-length'));
    res = { body: rest.subarray(0, n), complete: rest.length >= n, framing: `Content-Length : ${n} octets` };
  } else {
    res = { body: rest, complete: false, framing: 'ni longueur ni chunked : corps lu jusqu\'à la fermeture' };
  }
  return { httpVersion: m[1], status, reason: m[3] || '', head, headers, ...res };
}

// Connexion TCP : essaie chaque adresse (IPv6 / IPv4), utile pour localhost:5173 (Vite écoute parfois que sur ::1).
async function tcpConnect(host, port) {
  const addrs = await dns.promises.lookup(host, { all: true });
  const tDns = now();
  let lastErr;
  for (const a of addrs) {
    try {
      const socket = await new Promise((resolve, reject) => {
        const s = net.connect({ host: a.address, port, timeout: 5000 }, () => { s.setTimeout(0); resolve(s); });
        s.once('error', reject);
        s.once('timeout', () => { s.destroy(); reject(new Error(`Délai TCP dépassé vers ${a.address}:${port}`)); });
      });
      return { socket, address: a.address, tDns };
    } catch (e) { lastErr = e; }
  }
  throw lastErr;
}

// Poignée de main TLS sur le socket déjà ouvert. Vérification du certificat ACTIVE (comportement par défaut).
function tlsUpgrade(socket, host) {
  return new Promise((resolve, reject) => {
    const s = tls.connect({ socket, servername: net.isIP(host) ? undefined : host, ALPNProtocols: ['http/1.1'] }, () => resolve(s));
    s.once('error', (e) => reject(new Error('TLS refusé : ' + e.message)));
  });
}

// Lit la réponse jusqu'à ce qu'elle soit complète (Content-Length / chunked) ou que le serveur ferme.
function readResponse(socket, method, onFirstByte) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const finish = () => { clearTimeout(timer); socket.destroy(); resolve(Buffer.concat(chunks)); };
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('Délai de réponse dépassé (15 s)')); }, 15000);
    socket.on('data', (d) => {
      if (!chunks.length) onFirstByte();
      chunks.push(d);
      try { if (parseHttpResponse(Buffer.concat(chunks), method)?.complete) finish(); } catch { finish(); }
    });
    socket.on('end', finish);
    socket.on('close', finish);
    socket.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

async function rawHttp({ url, method = 'GET', headers = '', body = '' }) {
  const u = new URL(url);
  if (!/^https?:$/.test(u.protocol)) throw new Error('Seuls http:// et https:// sont acceptés');
  if (!/^[A-Z]+$/.test(method)) throw new Error('Méthode invalide');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const isHttps = u.protocol === 'https:';
  const port = Number(u.port) || (isHttps ? 443 : 80);
  const t = { start: now() };
  const { socket: tcp, address, tDns } = await tcpConnect(host, port);
  t.dns = tDns; t.tcp = now();
  let socket = tcp;
  let tlsProtocol = null;
  if (isHttps) { socket = await tlsUpgrade(tcp, host); t.tls = now(); tlsProtocol = socket.getProtocol(); }
  const request = buildRequest(u, method, headers, body);
  t.sent = now();
  socket.write(request);
  const raw = await readResponse(socket, method, () => { t.first = now(); });
  t.end = now();
  const res = parseHttpResponse(raw, method);
  if (!res) throw new Error('Réponse incomplète : le serveur a fermé avant la fin des en-têtes');
  return {
    request, address, port, tlsProtocol,
    status: res.status, reason: res.reason, httpVersion: res.httpVersion, headers: res.headers,
    head: res.head, framing: res.framing, complete: res.complete,
    bodySize: res.body.length, body: res.body.toString('utf8').slice(0, 20000),
    timings: {
      dns: ms(t.start, t.dns), tcp: ms(t.dns, t.tcp), tls: ms(t.tcp, t.tls),
      ttfb: ms(t.sent, t.first), download: ms(t.first, t.end), total: ms(t.start, t.end),
    },
  };
}

module.exports = { dnsInfo, dnsRaw, tlsInfo, rawHttp, buildQuery, parseDnsResponse, decodeChunked, parseHttpResponse, buildRequest };
