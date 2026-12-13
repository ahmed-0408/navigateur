// Tests sans Electron : `npm test`. Vérifie les parties écrites à la main (parsing DNS, chunked, HTTP brut, audit).
const assert = require('assert');
const http = require('http');
const insp = require('./inspector');
const { toUrl } = require('./pages');

async function main() {
  // --- Barre d'adresse ---
  assert.strictEqual(toUrl('localhost:5173'), 'http://localhost:5173');
  assert.strictEqual(toUrl('example.com'), 'https://example.com');
  assert.strictEqual(toUrl('http://a.b/c'), 'http://a.b/c');
  assert.match(toUrl('cours sécurité web'), /^nav:\/\/error\/\?code=-300&/); // pas une adresse -> page d'erreur

  // --- Paquet DNS construit à la main ---
  const q = insp.buildQuery('example.com', 'A', 0x1234);
  assert.strictEqual(q.toString('hex'), '123401000001000000000000076578616d706c6503636f6d0000010001');
  // Réponse fabriquée : la question + 1 réponse A dont le nom est un pointeur (c00c) vers la question
  const answer = Buffer.from('c00c000100010000003c00045db8d70e', 'hex');
  const resp = Buffer.concat([Buffer.from('123481800001000100000000', 'hex'), q.subarray(12), answer]);
  const parsed = insp.parseDnsResponse(resp);
  assert.deepStrictEqual(parsed.answers, [{ name: 'example.com', type: 'A', ttl: 60, data: '93.184.215.14' }]);

  // --- Chunked avec extension et trailers ---
  const c = insp.decodeChunked(Buffer.from('4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nExpires: demain\r\n\r\n'));
  assert.strictEqual(c.body.toString(), 'Wikipedia');
  assert.ok(c.complete);
  assert.ok(!insp.decodeChunked(Buffer.from('4\r\nWi')).complete);

  // --- Requête HTTP brute contre un serveur local lié à "localhost" (comme Vite, parfois seulement ::1) ---
  const server = http.createServer((req, res) => {
    if (req.url.startsWith('/code/')) { res.statusCode = Number(req.url.slice(6)); res.end(); }
    else if (req.url === '/chunked') { res.write('Bonjour '); setTimeout(() => res.end('le monde'), 50); }
    else { res.setHeader('Content-Length', 5); res.end(req.method === 'HEAD' ? undefined : 'salut'); }
  });
  await new Promise((r) => server.listen(0, 'localhost', r)); // port libre (5173 peut être pris par Vite)
  const base = `http://localhost:${server.address().port}`;
  try {
    const a = await insp.rawHttp({ url: base + '/chunked' });
    assert.strictEqual(a.status, 200);
    assert.strictEqual(a.body, 'Bonjour le monde');
    assert.match(a.framing, /chunked/);
    assert.match(a.request, /^GET \/chunked HTTP\/1\.1\r\nHost: localhost:\d+\r\n/);
    const b = await insp.rawHttp({ url: base + '/', method: 'POST', headers: 'X-Test: 1', body: 'abc' });
    assert.strictEqual(b.body, 'salut');
    assert.match(b.request, /Content-Length: 3\r\n/);
    const h = await insp.rawHttp({ url: base + '/', method: 'HEAD' });
    assert.strictEqual(h.bodySize, 0);
    // Le statut affiché est exactement celui envoyé par le serveur (les redirections ne sont pas suivies)
    for (const code of [200, 201, 204, 301, 302, 304, 400, 401, 403, 404, 500, 502, 503]) {
      assert.strictEqual((await insp.rawHttp({ url: `${base}/code/${code}` })).status, code);
    }
  } finally { server.close(); }

  // --- Audit de sécurité (pur) ---
  if (require('fs').existsSync(__dirname + '/audit.js')) {
    const { securityAudit } = require('./audit');
    const bad = securityAudit({ url: 'http://x.test/', headers: { server: ['Apache/2.4.1'], 'x-powered-by': ['PHP/7.0'] }, requests: [] });
    const good = securityAudit({
      url: 'https://x.test/', redirectsToHttps: true, requests: [],
      headers: {
        'strict-transport-security': ['max-age=31536000; includeSubDomains'], 'content-security-policy': ["default-src 'self'"],
        'x-frame-options': ['DENY'], 'x-content-type-options': ['nosniff'], 'referrer-policy': ['no-referrer'],
        'permissions-policy': ['camera=()'], 'set-cookie': ['sid=1; Secure; HttpOnly; SameSite=Lax'],
      },
    });
    assert.ok(bad.score < 40, 'mauvais site : ' + bad.score);
    assert.strictEqual(good.score, 100);
  }

  // --- Réseau réel (ignoré si hors ligne) ---
  try {
    const d = await insp.dnsInfo('example.com');
    assert.ok(d.records.A.values.length > 0);
    const raw = await insp.dnsRaw('example.com', 'A');
    assert.ok(raw.answers.length > 0);
    const t = await insp.tlsInfo('example.com');
    assert.ok(t.authorized && t.chain.length >= 2);
    const e = await insp.rawHttp({ url: 'https://example.com/' });
    assert.strictEqual(e.status, 200);
    console.log('réseau OK :', d.records.A.values[0].address, raw.server, t.protocol, t.alpn, e.timings);
  } catch (err) { console.log('réseau ignoré :', err.message); }

  console.log('Tous les tests passent.');
}

main().catch((e) => { console.error(e); process.exit(1); });
