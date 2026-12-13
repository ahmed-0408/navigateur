// Pages internes (protocole nav://) et conversion de la saisie de la barre d'adresse.
// Ce fichier n'utilise pas Electron : il peut être testé avec Node seul.

// Transforme ce que l'utilisateur tape en URL. Un texte qui n'est pas une adresse donne une page d'erreur explicative.
function toUrl(text) {
  const t = text.trim();
  if (!t) return 'nav://home/';
  if (/^(https?|nav):\/\//i.test(t)) return t;
  // localhost et adresses IP : le plus souvent un serveur de dev en HTTP (ex. Vite sur 5173)
  if (/^(localhost|\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:]+\])(:\d+)?(\/.*)?$/i.test(t)) return 'http://' + t;
  // Un nom de domaine sans espace (ex. example.com/page) : on suppose HTTPS
  if (/^[^\s/]+\.[a-z]{2,}(:\d+)?(\/\S*)?$/i.test(t)) return 'https://' + t;
  // Ni URL ni nom de domaine : aucun serveur à contacter (même code que Chromium : ERR_INVALID_URL)
  return 'nav://error/?' + new URLSearchParams({ code: -300, desc: 'ERR_INVALID_URL', url: t });
}

// Échappe le texte injecté dans le HTML (une URL peut contenir < ou ").
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

// Style commun : suit le thème clair/sombre (nativeTheme pilote prefers-color-scheme).
const CSS = `
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--mut:#667085;--acc:#3b6ef5;--bd:#e3e6ec;--bad:#d92d20}
@media(prefers-color-scheme:dark){:root{--bg:#16181d;--card:#20232a;--fg:#e8eaf0;--mut:#9aa1ad;--acc:#7aa2ff;--bd:#2e323b}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,"Segoe UI",sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:720px;margin:0 auto;padding:12vh 24px 40px}
h1{font-weight:600;letter-spacing:-.02em}a{color:var(--acc)}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:20px 24px;box-shadow:0 1px 3px #0000000d}
code{background:var(--bd);padding:1px 6px;border-radius:6px}
.btn{display:inline-block;padding:9px 16px;border-radius:10px;background:var(--acc);color:#fff;text-decoration:none;margin-right:8px}
.btn.ghost{background:transparent;color:var(--bad);border:1px solid var(--bad)}`;

const page = (title, body) =>
  `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>${esc(title)}</title><style>${CSS}</style></head><body><main>${body}</main></body></html>`;

// Page d'accueil : favoris.
function homePage(bookmarks) {
  const tiles = bookmarks.map((b) => {
    const host = new URL(b.url).host;
    return `<a class="tile" href="${esc(b.url)}"><span>${esc(host[0]?.toUpperCase() || '?')}</span><small>${esc(b.title || host)}</small></a>`;
  }).join('');
  return page('Nouvel onglet', `
<style>
.hint{text-align:center;color:var(--mut);margin:16px 0 36px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(110px,1fr));gap:14px}
.tile{display:flex;flex-direction:column;align-items:center;gap:8px;padding:16px 8px;border-radius:14px;background:var(--card);border:1px solid var(--bd);text-decoration:none;color:var(--fg)}
.tile:hover{border-color:var(--acc)}.tile span{width:40px;height:40px;border-radius:50%;display:grid;place-items:center;background:var(--acc);color:#fff;font-weight:600}
.tile small{max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}h1{text-align:center;font-size:40px;margin:0}</style>
<h1>Navigateur</h1>
<p class="hint">Tapez une adresse dans la barre ci-dessus : <code>example.com</code>, <code>localhost:5173</code>…</p>
${bookmarks.length ? `<div class="grid">${tiles}</div>` : '<p class="hint">Ajoutez des favoris avec l\'étoile ☆ de la barre d\'adresse.</p>'}`);
}

// Explication pédagogique des erreurs réseau de Chromium (code -> [titre, cause, que faire]).
const ERRORS = {
  '-300': ['Adresse invalide', 'Le texte saisi n\'est ni une URL (http://…, https://…) ni un nom de domaine (example.com) : le navigateur ne sait pas quel serveur contacter, il n\'y a aucun nom à résoudre en DNS.', 'Tapez une adresse, par exemple <code>example.com</code> ou <code>localhost:5173</code>.'],
  '-105': ['Adresse introuvable (DNS)', 'Le serveur DNS a répondu qu\'aucun enregistrement A/AAAA n\'existe pour ce nom (NXDOMAIN, affiché par Chrome comme DNS_PROBE_FINISHED_NXDOMAIN). Aucune adresse IP, donc aucune connexion TCP possible.', 'Vérifiez l\'orthographe du domaine, ou testez avec <code>nslookup nom</code>.'],
  '-102': ['Connexion refusée (TCP)', 'La machine existe mais a répondu au SYN par un RST : aucun programme n\'écoute sur ce port.', 'Démarrez le serveur (ex. <code>npm run dev</code> pour Vite sur 5173) et vérifiez le port.'],
  '-118': ['Délai de connexion dépassé (TCP)', 'Aucune réponse au SYN : machine éteinte, ou pare-feu qui jette les paquets.', 'Vérifiez l\'adresse, le pare-feu et la connexion réseau.'],
  '-101': ['Connexion réinitialisée', 'La connexion TCP a été coupée brutalement (RST) pendant l\'échange.', 'Réessayez ; un proxy, un pare-feu ou un serveur surchargé peut en être la cause.'],
  '-106': ['Pas de connexion Internet', 'Aucune interface réseau n\'est connectée.', 'Vérifiez le Wi-Fi ou le câble.'],
  '-109': ['Adresse inaccessible', 'Aucune route réseau vers cette adresse IP.', 'Vérifiez l\'adresse et la configuration réseau.'],
  '-324': ['Réponse vide', 'Le serveur a fermé la connexion sans envoyer de réponse HTTP.', 'Le serveur a probablement planté ou parle un autre protocole sur ce port.'],
  '-107': ['Erreur de protocole TLS', 'La poignée de main TLS a échoué (le serveur ne parle peut-être pas TLS sur ce port).', 'Essayez http:// si c\'est un serveur de développement.'],
  '-113': ['Version ou chiffrement TLS incompatible', 'Le client et le serveur n\'ont trouvé aucune version TLS ni suite de chiffrement commune.', 'Le serveur doit activer TLS 1.2 ou 1.3.'],
  '-200': ['Certificat : nom invalide', 'Le certificat présenté ne contient pas ce nom de domaine dans son SAN : il a été émis pour un autre site.', 'Ne continuez que si vous savez pourquoi (ex. serveur de test).'],
  '-201': ['Certificat expiré', 'La date actuelle est en dehors de la période de validité (notBefore / notAfter) du certificat.', 'L\'administrateur doit renouveler le certificat (ex. certbot renew).'],
  '-202': ['Autorité de certification inconnue', 'Le certificat n\'est signé par aucune autorité de confiance : il est auto-signé ou la chaîne est incomplète.', 'Ne continuez que pour un serveur que vous contrôlez.'],
};

// Page d'erreur ; token = jeton à usage unique pour « Continuer quand même » (erreurs de certificat).
function errorPage(code, desc, url, token) {
  const [title, cause, todo] = ERRORS[code] || ['Impossible d\'afficher la page', 'Erreur réseau renvoyée par Chromium.', 'Réessayez plus tard.'];
  const proceed = token
    ? `<p><a class="btn ghost" href="nav://proceed/?token=${esc(token)}">Continuer quand même (dangereux)</a></p>`
    : '';
  return page(title, `
<h1>${esc(title)}</h1>
<div class="card">
<p><b>URL :</b> ${esc(url)}<br><b>Code :</b> <code>${esc(desc)}</code> (${esc(code)})</p>
<p><b>Cause :</b> ${cause}</p><p><b>Que faire :</b> ${todo}</p>
</div>
${/^https?:\/\//i.test(url) ? `<p style="margin-top:20px"><a class="btn" href="${esc(url)}">Réessayer</a></p>` : ''}${proceed}`);
}

module.exports = { toUrl, homePage, errorPage, esc };
