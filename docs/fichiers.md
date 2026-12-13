# Rôle de chaque fichier (pour la présentation)

## Vue d'ensemble en 3 phrases

Electron lance deux sortes de processus : le **processus principal** (Node.js, accès au réseau et aux fichiers) et des **processus de rendu** (Chromium, qui affichent des pages). Mon interface (onglets, barre d'adresse, inspecteur) est une page HTML ; chaque site visité s'affiche dans une **WebContentsView** séparée et sandboxée. Les deux ne communiquent que par **IPC**, à travers `preload.js`.

```
 Interface (renderer/)  ──IPC──►  preload.js  ──►  main.js  ──►  inspector.js / audit.js (sockets)
        ▲                                             │
        └──────── événements (onglet mis à jour, requête réseau) ◄──┘
 Pages web : WebContentsView (Chromium, sandbox, pas de Node)
```

---

## Processus principal (Node.js)

### `main.js` : le chef d'orchestre
- **Fenêtre** : crée la `BrowserWindow` qui affiche l'interface.
- **Onglets** : un onglet = une `WebContentsView` ; création, activation, fermeture. L'interface lui envoie la zone libre où poser la page (`setBounds`).
- **Raccourcis clavier** (`before-input-event`) : Ctrl+T, Ctrl+W, Ctrl+L, Ctrl+R, Ctrl+Tab, F12, Alt+←/→. Captés ici pour marcher même quand le focus est dans la page web.
- **Erreurs** : `did-fail-load` → page d'erreur `nav://error` avec le code Chromium.
- **Certificats** : `certificate-error` refuse par défaut ; « Continuer quand même » n'est accepté qu'avec un jeton aléatoire à usage unique (un site ne peut pas le deviner).
- **Indicateur de sécurité** : vert (HTTPS), orange (HTTP), rouge (certificat invalide accepté).
- **Favoris, historique, thème** : stockés dans `data.json` (dossier `userData`).
- **Journal réseau** : `session.webRequest` observe chaque requête des pages (méthode, URL, statut, en-têtes, durée, cache).
- **Stockage** : lit les cookies et la taille du cache par l'API de la session, et peut les effacer.
- **Pages internes** : protocole `nav://` (accueil, erreurs), servies avec une CSP qui interdit tout script.
- **IPC** : `ipcMain.handle(...)` relie chaque bouton de l'interface à une fonction.

> À dire : « main.js gère tout ce qui touche au système : fenêtre, onglets, sécurité des certificats, stockage. L'interface ne fait qu'afficher. »

### `preload.js` : le pont sécurisé
Expose `window.api` à l'interface avec une **liste blanche** de canaux IPC. Un canal qui n'est pas dans la liste est refusé. Grâce à `contextIsolation: true` et `nodeIntegration: false`, l'interface n'a jamais accès à Node.

> À dire : « Même si quelqu'un injectait du code dans l'interface, il ne pourrait appeler que ces canaux-là, pas lire mes fichiers. »

### `inspector.js` : les outils réseau écrits à la main (le cœur du cours)
- **DNS avec le module `dns`** : A, AAAA, CNAME, MX, NS, TXT avec TTL et temps de résolution ; `dns.lookup` pour ce que voit le système (fichier hosts).
- **DNS « à la main »** : construit le paquet (12 octets d'en-tête + nom en labels + type + classe), l'envoie en **UDP sur le port 53** avec `dgram`, puis lit la réponse octet par octet, y compris la compression de noms (pointeurs `0xC0`).
- **TLS** : `tls.connect` donne la version, la suite de chiffrement, l'ALPN (h2 / http/1.1), puis le parcours de la chaîne de certificats et les alertes (expiré, auto-signé, nom absent du SAN).
- **HTTP brut** : ouvre un socket TCP (`net`), ajoute TLS si https (`tls`), **écrit la requête HTTP/1.1 en texte** et lit la réponse : ligne de statut, en-têtes, corps délimité par `Content-Length`, `chunked` ou la fermeture. Il mesure DNS → TCP → TLS → TTFB → téléchargement. Pas de fetch, axios ni http.request.

> À dire : « Ici, rien n'est fait par une bibliothèque : je construis les paquets et les requêtes moi-même. »

### `audit.js` : la note de sécurité et le serveur
- **Audit /100** en 11 points : HTTPS, redirection HTTP→HTTPS, HSTS, CSP, anti-clickjacking, nosniff, Referrer-Policy, Permissions-Policy, cookies (Secure / HttpOnly / SameSite), fuite de version du serveur, contenu mixte. Chaque point a une explication et un correctif.
- **Identification du serveur** : trois requêtes normales (HEAD /, GET d'une page inexistante, OPTIONS /), puis lecture des en-têtes `Server`, `X-Powered-By` et du contenu de la page 404.

> À dire : « C'est une analyse passive : je lis ce que le serveur envoie à tout le monde, je n'attaque rien. »

### `pages.js` : barre d'adresse et pages internes
- `toUrl()` : `localhost:5173` → `http://localhost:5173`, `example.com` → `https://example.com`. Un texte qui n'est pas une adresse donne la page « Adresse invalide ».
- La page d'accueil (favoris) et les pages d'erreur pédagogiques : -105 = DNS, -102 / -118 = TCP, -200…-299 = certificat, -300 = adresse invalide.

---

## Interface (processus de rendu, `renderer/`)

### `renderer/index.html` : la structure
Barre d'onglets, barre d'outils (précédent, suivant, recharger, accueil, cadenas, barre d'adresse, étoile), boutons Favoris / Historique / Inspecteur / Thème, la zone `#viewport` où se pose la page web et le panneau latéral. Une CSP limite les scripts à ceux du projet.

### `renderer/style.css` : l'apparence
Variables CSS (couleurs, arrondis, ombres), thème sombre via `prefers-color-scheme` (piloté par `nativeTheme` dans main.js), mise en page en flexbox.

### `renderer/app.js` : le navigateur côté interface
Affiche les onglets et la barre d'adresse à partir des messages de main.js, envoie les actions (naviguer, fermer, favori…), gère les panneaux Favoris et Historique, les raccourcis reçus et le thème. Un `ResizeObserver` envoie à main.js la position de `#viewport`.

### `renderer/inspector.js` : l'affichage de l'inspecteur
Les 7 onglets : Réseau, DNS, TLS, HTTP brut, Sécurité, Serveur, Stockage. Il ne fait **aucun** appel réseau lui-même : il demande à main.js (`api.call`) et met le résultat en forme (tableaux, chronologie colorée, paquet DNS en hexadécimal).

---

## Autres fichiers

| Fichier | Rôle |
|---|---|
| `package.json` | Nom du projet, dépendance Electron, commandes `npm start` et `npm test` |
| `test.js` | Tests sans Electron : URL, paquet DNS, chunked, codes de statut HTTP, audit |
| `README.md` | Lancer le projet, fonctionnalités, organisation |
| `docs/explications.md` | Schéma DNS → TCP → TLS → HTTP, Chromium vs mon code, 15 questions / réponses |
| `docs/demo.md` | Scénario de démo de 5 minutes |
| `.gitignore` | Exclut `node_modules/` |

## Qui fait quoi (question classique)

- **Chromium** affiche les pages et fait leurs requêtes.
- **Moi** : tout le navigateur autour (onglets, barre d'adresse, favoris, historique, erreurs, sécurité des certificats) et l'inspecteur, avec DNS, TLS et HTTP écrits sur des sockets.
