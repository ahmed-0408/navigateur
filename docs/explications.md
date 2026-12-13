# Explications techniques

## 1. Le trajet d'une requête : DNS → TCP → TLS → HTTP

```mermaid
sequenceDiagram
    participant N as Navigateur
    participant D as Serveur DNS (UDP 53)
    participant S as Serveur web (TCP 443)
    N->>D: Requête DNS « A example.com ? » (ID, RD=1)
    D-->>N: Réponse : 104.20.23.154, TTL 129 s
    Note over N,S: TCP : poignée de main en 3 temps
    N->>S: SYN
    S-->>N: SYN-ACK
    N->>S: ACK
    Note over N,S: TLS 1.3 (1 aller-retour)
    N->>S: ClientHello (SNI = example.com, ALPN = h2, http/1.1, suites)
    S-->>N: ServerHello + certificat + Finished
    N->>N: Vérifie la chaîne, les dates, le nom (SAN)
    N->>S: Finished
    Note over N,S: HTTP (chiffré dans TLS)
    N->>S: GET / HTTP/1.1, Host: example.com
    S-->>N: HTTP/1.1 200 OK + en-têtes + corps
```

Ce que l'inspecteur mesure pour chaque étape (onglet *HTTP brut*) :
**DNS** (résolution du nom) → **TCP** (connexion) → **TLS** (poignée de main) → **TTFB** (attente du premier octet après l'envoi) → **téléchargement**.

Ce qu'une erreur veut dire, couche par couche :
- `ERR_NAME_NOT_RESOLVED` (-105) : couche **DNS**, le nom n'existe pas (NXDOMAIN).
- `ERR_CONNECTION_REFUSED` (-102) : couche **TCP**, la machine répond RST, aucun programme n'écoute sur ce port.
- `ERR_CONNECTION_TIMED_OUT` (-118) : couche **TCP**, pas de SYN-ACK (pare-feu ou machine éteinte).
- `ERR_CERT_*` (-200 à -299) : couche **TLS**, certificat expiré, auto-signé ou pour un autre nom.

## 2. Ce que fait Chromium, ce que j'ai écrit

| Fait par Chromium (Electron) | Écrit par moi |
|---|---|
| Afficher les pages (HTML, CSS, JS), HTTP/2, HTTP/3, cache, cookies | L'interface : onglets, barre d'adresse, favoris, historique, thème (`renderer/`) |
| La pile réseau des pages (DNS, TCP, TLS, HTTP) | La gestion des onglets en `WebContentsView` et les raccourcis (`main.js`) |
| La vérification des certificats des pages | La décision face à un certificat invalide : refus, page d'erreur, jeton « continuer » |
| Les requêtes que je vois dans l'onglet Réseau | Leur observation avec `webRequest` et leur affichage |
| — | **Le client DNS** : construction et lecture du paquet UDP (RFC 1035, compression de noms) |
| — | **L'analyse TLS** avec `tls.connect` : version, suite, ALPN, parcours de la chaîne, alertes |
| — | **Le client HTTP/1.1** : requête écrite en texte, lecture de la réponse, parsing du statut, des en-têtes, de `Content-Length` et de `chunked` |
| — | **L'audit de sécurité** (note /100) et l'identification du serveur |

Les outils de l'inspecteur n'utilisent ni `fetch`, ni `axios`, ni `http.request` : seulement des sockets (`net`, `tls`, `dgram`).

## 3. Questions probables de soutenance

**1. Pourquoi Electron et pas un navigateur écrit de zéro ?**
Écrire un moteur de rendu (HTML, CSS, JavaScript) prend des années. Electron fournit Chromium, ce qui rend le navigateur utilisable au quotidien. La partie qui concerne le cours (DNS, TLS, HTTP, sécurité) est écrite à la main dans l'inspecteur.

**2. Quelle différence entre `WebContentsView` et `BrowserView` ?**
`BrowserView` est déprécié depuis Electron 30. `WebContentsView` est une vue qui contient sa propre page Chromium ; on l'ajoute à `win.contentView` et on fixe sa position avec `setBounds`.

**3. À quoi servent `contextIsolation`, `nodeIntegration: false` et `sandbox` ?**
Une page web ne doit jamais accéder à Node (fichiers, processus). `nodeIntegration: false` retire Node, `contextIsolation` sépare le JavaScript de la page de celui du preload, et `sandbox` enferme le processus de rendu au niveau du système. Une faille XSS sur un site ne donne donc pas accès à la machine.

**4. Comment l'interface communique-t-elle avec le processus principal ?**
Par IPC. `preload.js` expose `window.api.call(canal)` avec une **liste blanche** : un canal qui n'est pas dans la liste est refusé.

**5. Que se passe-t-il avec un certificat expiré ?**
Chromium émet `certificate-error`. Je réponds `callback(false)` par défaut : la page échoue avec `ERR_CERT_DATE_INVALID` et j'affiche une page d'erreur pédagogique. Si l'utilisateur clique « Continuer », l'hôte est ajouté à une liste d'exceptions pour la session et le cadenas devient rouge.

**6. Un site malveillant pourrait-il cliquer « Continuer » à ta place ?**
Non. Le lien contient un jeton aléatoire (`crypto.randomUUID()`) généré pour cette page d'erreur, et `will-navigate` le vérifie. Un site ne peut pas deviner le jeton.

**7. Comment est construit un paquet DNS ?**
12 octets d'en-tête (ID, drapeaux dont RD=1, nombre de questions), puis le nom découpé en labels (`07 example 03 com 00`), puis le type (1 = A, 28 = AAAA…) et la classe (1 = IN). Dans la réponse, les noms sont souvent compressés : deux bits à 1 (`0xC0`) indiquent un pointeur vers un nom déjà écrit plus haut.

**8. Pourquoi le DNS utilise-t-il UDP ?**
Une question et une réponse tiennent dans un seul datagramme : pas besoin de la poignée de main de TCP, c'est plus rapide. On passe en TCP si la réponse est trop grosse (bit TC) ou pour les transferts de zone.

**9. Quelle différence entre `dns.lookup` et `dns.resolve` ?**
`lookup` utilise le système (`getaddrinfo`), donc aussi le fichier `hosts` : c'est ce qui fait marcher `localhost`. `resolve` interroge directement un serveur DNS et donne les TTL.

**10. Comment sait-on où finit le corps d'une réponse HTTP/1.1 ?**
Trois cas : `Content-Length: n` (on lit n octets), `Transfer-Encoding: chunked` (des morceaux `taille-en-hexa\r\ndonnées\r\n` jusqu'à un morceau de taille 0), ou sinon jusqu'à la fermeture de la connexion. Pour HEAD, 204 et 304, il n'y a pas de corps.

**11. Pourquoi envoyer l'en-tête `Host` ?**
Il est obligatoire en HTTP/1.1. Plusieurs sites partagent la même IP (hébergement virtuel) ; le serveur choisit le site grâce à `Host`. En HTTPS, le même rôle est joué plus tôt par le **SNI** dans le ClientHello, pour choisir le bon certificat.

**12. Qu'est-ce que HSTS et contre quoi protège-t-il ?**
`Strict-Transport-Security: max-age=31536000` dit au navigateur de n'utiliser que HTTPS pour ce domaine pendant un an. Il protège contre le *SSL stripping*, où un attaquant intercepte la première requête en `http://` avant la redirection.

**13. À quoi sert la Content-Security-Policy ?**
C'est une liste blanche des sources autorisées (scripts, images, iframes…). Même si un attaquant injecte un `<script>` (XSS), le navigateur refuse de l'exécuter s'il ne vient pas d'une source permise. `unsafe-inline` affaiblit beaucoup cette protection.

**14. Que signifient Secure, HttpOnly et SameSite sur un cookie ?**
`Secure` : le cookie n'est envoyé qu'en HTTPS. `HttpOnly` : JavaScript ne peut pas le lire (un vol par XSS est impossible). `SameSite=Lax/Strict` : il n'est pas envoyé sur les requêtes venant d'autres sites (protection CSRF).

**15. Comment identifies-tu le serveur, et est-ce une attaque ?**
J'envoie trois requêtes normales : `HEAD /`, `GET` d'une page inexistante et `OPTIONS /`. Je lis l'en-tête `Server`, `X-Powered-By`, les en-têtes propres à un service (`cf-ray` = Cloudflare) et le contenu de la page 404 (`Cannot GET /` = Express). C'est de l'analyse passive, comme ce que fait n'importe quel navigateur : pas de scan de ports, pas de TRACE, pas de charge malveillante. Pour se protéger : `server_tokens off;` (nginx) et `app.disable('x-powered-by')` (Express).

**Bonus : pourquoi le contenu mixte n'apparaît-il pas dans l'onglet Réseau ?**
Chromium bloque un script `http://` sur une page HTTPS **avant** de l'envoyer : la requête n'existe jamais. Je le détecte grâce à l'avertissement « Mixed Content » que Chromium écrit dans la console de la page (`console-message`).
