# Navigateur web avec inspecteur réseau et sécurité

> Projet du cours **Administration et Sécurité des Serveurs Web** · ISIMS Sfax · Groupe de TD1
> **Ahmed Gargouri** et **Mohamed Sahbi Abderrahim**

Un vrai navigateur, utilisable au quotidien (moteur Chromium via Electron), avec en plus un **inspecteur** qui montre chaque couche d'une requête web : **DNS → TCP → TLS → HTTP**, et l'**audit des en-têtes de sécurité** du serveur.

Les outils réseau de l'inspecteur sont **écrits à la main sur des sockets** (`dgram`, `net`, `tls`) : pas de `fetch`, `axios` ni `http.request`.

![Audit de sécurité de github.com](docs/securite.png)

---

## Sommaire

- [Démarrage rapide](#démarrage-rapide)
- [Fonctionnalités](#fonctionnalités)
- [Le protocole HTTP vu par l'inspecteur](#le-protocole-http-vu-par-linspecteur)
- [Architecture](#architecture)
- [Sécurité du navigateur](#sécurité-du-navigateur)
- [Structure du projet](#structure-du-projet)
- [Tests](#tests)
- [Problèmes fréquents](#problèmes-fréquents)
- [Documentation](#documentation)

---

## Démarrage rapide

**Prérequis** : [Node.js](https://nodejs.org) 18 ou plus récent (testé avec Node 22), npm, Git. Windows, macOS ou Linux.

```bash
git clone https://github.com/ahmed-0408/navigateur.git
cd navigateur
npm install
npm start
```

- **Premier lancement** : Electron télécharge son binaire (~100 Mo) au premier `npm start`. Il faut une connexion Internet.
- **Configuration** : aucune. Favoris, historique et thème sont créés automatiquement dans `%APPDATA%\navigateur\data.json` (Windows) ou `~/.config/navigateur/` (Linux).

| Commande | Rôle |
|---|---|
| `npm start` | Lance le navigateur |
| `npm test` | Lance les tests Node (sans ouvrir de fenêtre) |

---

## Fonctionnalités

### Le navigateur

| | |
|---|---|
| ![Page d'accueil](docs/accueil.png) | ![Historique](docs/historique.png) |

- **Onglets** avec titre, favicon et indicateur de chargement ; une page Chromium isolée (`WebContentsView`) par onglet.
- **Barre d'adresse intelligente** : `localhost:5173` → `http://localhost:5173`, `example.com` → `https://example.com`. Un texte qui n'est pas une adresse affiche « Adresse invalide ».
- **Indicateur de sécurité** : cadenas vert (HTTPS valide), orange (HTTP), rouge (certificat invalide). Un clic ouvre les détails du certificat.
- **Favoris** (★), **historique** filtrable, **thème** système / clair / sombre.
- **Raccourcis** : `Ctrl+T` nouvel onglet · `Ctrl+W` fermer · `Ctrl+L` barre d'adresse · `Ctrl+R` / `F5` recharger · `Ctrl+Tab` / `Ctrl+Maj+Tab` changer d'onglet · `Alt+←/→` précédent / suivant · `F12` inspecteur.

### Des pages d'erreur qui expliquent la cause

| | |
|---|---|
| ![Erreur DNS](docs/erreur-dns.png) | ![Certificat expiré](docs/erreur-certificat.png) |

Chaque code d'erreur Chromium est relié à la couche du cours qui a échoué (`-105` DNS, `-102` / `-118` TCP, `-200` à `-299` certificat), avec la cause et la solution. Un certificat invalide est **refusé par défaut** ; « Continuer quand même » est un choix explicite.

### L'inspecteur (F12)

Pour la page de l'onglet actif :

| Onglet | Ce qu'il montre | Écrit avec |
|---|---|---|
| **Réseau** | Toutes les requêtes de la page : méthode, URL, statut, type, taille, durée, en-têtes, « depuis le cache » | `session.webRequest` |
| **DNS** | A, AAAA, CNAME, MX, NS, TXT avec TTL, temps et serveur DNS ; **paquet UDP construit octet par octet** | `dns`, `dgram` |
| **TLS** | Version, suite de chiffrement, ALPN, chaîne de certificats, SAN, dates, empreinte SHA-256, alertes | `tls.connect` |
| **HTTP brut** | Requête HTTP/1.1 tapée en texte sur un socket, réponse brute, parsing manuel, chronologie DNS → TCP → TLS → TTFB | `net`, `tls` |
| **Sécurité** | Note /100 : HTTPS, redirection, HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, cookies, fuite de version, contenu mixte ; un correctif par point | en-têtes reçus |
| **Serveur** | Serveur probable (nginx, Apache, IIS, Express, Vite, Cloudflare…) | `HEAD /`, `GET` d'une page 404, `OPTIONS` |
| **Stockage** | Cookies (Secure, HttpOnly, SameSite, expiration), taille du cache, requêtes servies par le cache ; suppression des cookies et vidage du cache | `session.cookies`, `clearCache` |

| | |
|---|---|
| ![Réseau](docs/reseau.png) | ![DNS en UDP brut](docs/dns-udp.png) |
| ![TLS](docs/tls.png) | ![Serveur](docs/serveur.png) |

---

## Le protocole HTTP vu par l'inspecteur

L'onglet **HTTP brut** ouvre un socket, écrit la requête en texte et découpe la réponse à la main : ligne de statut, en-têtes, puis corps délimité par `Content-Length`, `Transfer-Encoding: chunked` ou la fermeture de la connexion.

### Requête et réponse

```http
POST /post HTTP/1.1                     ← ligne de requête : méthode, chemin, version
Host: httpbin.org                       ← en-têtes « Nom: valeur »
Content-Type: application/json
Content-Length: 16
Connection: close
                                        ← ligne vide : fin des en-têtes
{"cours":"http"}                        ← corps (16 octets)
```

```http
HTTP/1.1 200 OK                         ← ligne de statut : version, code, phrase
Content-Type: application/json
Content-Length: 385

{ "method": "POST", "data": "{\"cours\":\"http\"}", … }
```

### Méthodes

Toutes sont disponibles dans HTTP brut. Les résultats ci-dessous sont de vrais essais.

| Méthode | Rôle | Sûre | Idempotente | Résultat réel |
|---|---|:-:|:-:|---|
| `GET` | Lire une ressource | ✅ | ✅ | `example.com` → 200 + page HTML |
| `HEAD` | Comme GET, sans le corps | ✅ | ✅ | `example.com` → 200, 0 octet |
| `POST` | Envoyer des données | ❌ | ❌ | `httpbin.org/post` → 200, données renvoyées |
| `PUT` | Créer ou remplacer | ❌ | ✅ | — |
| `DELETE` | Supprimer | ❌ | ✅ | — |
| `OPTIONS` | Méthodes permises | ✅ | ✅ | `example.com` → 405 Method Not Allowed |

### Codes de statut

| Famille | Sens | Vus avec ce navigateur |
|---|---|---|
| **2xx** | Succès | 200 OK, 206 Partial Content (vidéo avec `Range`) |
| **3xx** | Redirection / cache | 301 (`http://github.com` → `Location: https://github.com/`), 304 Not Modified |
| **4xx** | Erreur du client | 404 Not Found, 405 Method Not Allowed |
| **5xx** | Erreur du serveur | 500, 502, 503 (serveur local de `npm test`) |

Si DNS, TCP ou TLS échoue, **il n'y a pas de code de statut** : la requête HTTP n'est jamais partie, c'est le navigateur qui affiche sa page d'erreur.

### Cache

| | |
|---|---|
| ![Cache dans l'onglet Stockage](docs/cache-stockage.png) | ![Requête conditionnelle 304](docs/http-304-haut.png) |

1. **Première visite** : `200 OK` avec `Cache-Control`, `Last-Modified` ou `ETag` ; Chromium garde une copie sur le disque.
2. **Copie fraîche** (`max-age` non dépassé) : servie depuis le disque, sans réseau. L'onglet Réseau affiche « Depuis le cache : oui ».
3. **Copie périmée** : requête conditionnelle `If-Modified-Since` / `If-None-Match` → `304 Not Modified` sans corps, ou `200` avec la nouvelle version.

À essayer : dans HTTP brut, envoyer `GET https://example.com/` avec l'en-tête `If-Modified-Since: <valeur de Last-Modified>`. Le serveur répond **304**, 0 octet.

---

## Architecture

```mermaid
flowchart LR
  UI["Interface<br/>renderer/"] -- IPC --> P["preload.js<br/>liste blanche"] --> M["main.js<br/>onglets, certificats,<br/>journal réseau"]
  M --> I["inspector.js / audit.js<br/>sockets dgram · net · tls"]
  M --> V["WebContentsView<br/>1 par onglet, sandbox"]
  I -- "UDP 53, TCP 80/443" --> S(("Serveurs<br/>DNS / web"))
  V -- Chromium --> S
```

| Fait par Chromium | Écrit par nous |
|---|---|
| Affichage HTML/CSS, JavaScript des pages | Navigateur : onglets, barre d'adresse, favoris, historique, pages d'erreur |
| Requêtes des pages, cache disque | Client DNS en UDP, analyse TLS, client HTTP/1.1 brut |
| Vérification des certificats | Décision d'accepter ou non, audit de sécurité, identification du serveur |

---

## Sécurité du navigateur

- `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` pour toutes les pages : un site ne peut pas accéder à Node.js.
- L'interface ne parle au processus principal que par une **liste blanche de canaux IPC** (`preload.js`).
- Certificat invalide **refusé par défaut** ; l'exception passe par un **jeton à usage unique** (`crypto.randomUUID`) qu'aucun site ne peut deviner.
- Pages internes `nav://` servies avec une CSP `default-src 'none'` (aucun script).
- **Analyse passive uniquement** : l'inspecteur n'envoie que des requêtes normales (`GET`, `HEAD`, `OPTIONS`), sans scan ni outil offensif.

---

## Structure du projet

```
navigateur/
├── main.js            fenêtre, onglets, raccourcis, IPC, certificats, journal réseau, stockage
├── preload.js         pont IPC sécurisé (liste blanche)
├── inspector.js       DNS (module dns + paquet UDP), TLS, HTTP brut sur socket
├── audit.js           note de sécurité /100 et identification du serveur
├── pages.js           saisie → URL, page d'accueil, pages d'erreur nav://
├── renderer/
│   ├── index.html     structure de l'interface
│   ├── style.css      thème clair / sombre (variables CSS)
│   ├── app.js         onglets, barre d'adresse, favoris, historique
│   └── inspector.js   affichage des 7 onglets de l'inspecteur
├── test.js            tests automatiques
└── docs/              explications, scénario de démo, captures
```

Une seule dépendance : **Electron**. Le reste vient des modules natifs de Node.js (`dns`, `dgram`, `net`, `tls`, `crypto`, `fs`). Aucun fichier ne dépasse 400 lignes.

---

## Tests

```bash
npm test
```

Sans ouvrir Electron, les tests vérifient :
- la conversion de la saisie en URL ;
- la construction et la lecture du paquet DNS ;
- le décodage `chunked` ;
- 13 codes de statut sur un serveur HTTP local (200 à 503) ;
- l'audit de sécurité.

---

## Problèmes fréquents

| Problème | Solution |
|---|---|
| `npm start` reste sur « Downloading Electron binary… » | Le premier lancement télécharge Electron : vérifier la connexion Internet, patienter. |
| `localhost:5173` affiche « Connexion refusée » | L'application React n'est pas lancée : `npm run dev` dans son dossier. |
| `expired.badssl.com` met du temps à répondre | Le site de test est parfois lent : réessayer. |
| Une page s'affiche en « Adresse invalide » | Le texte tapé n'est pas une adresse : ajouter le domaine (`.com`, `.tn`…) ou `http://`. |

---

## Documentation

- [docs/explications.md](docs/explications.md) : schéma d'une requête (DNS → TCP → TLS → HTTP), Chromium vs notre code, questions/réponses de soutenance.
- [docs/demo.md](docs/demo.md) : scénario de démonstration de 5 minutes.
- [docs/fichiers.md](docs/fichiers.md) : rôle de chaque fichier.
- `Expose_Navigateur_TD1_v2.pptx` : présentation.
