# Scénario de démo (5 minutes)

Avant : lancer l'app React (`npm run dev` → http://localhost:5173), puis `npm start`.

**0:00 – Le navigateur (45 s)**
1. Page d'accueil et favoris. Taper `cours sécurité web` → page « Adresse invalide » : ce n'est ni une URL ni un nom de domaine, donc rien à résoudre en DNS.
2. `Ctrl+T`, taper `localhost:5173` sans `http://` → mon app React s'affiche. Montrer l'indicateur orange **Non sécurisé** (HTTP).
3. `Ctrl+T`, `example.com` → cadenas vert. Cliquer l'étoile ★ pour l'ajouter aux favoris. `Ctrl+Tab` pour changer d'onglet.

**0:45 – Le trajet d'une requête sur example.com (1 min 30)**
4. `F12` → **Réseau** : la liste des requêtes ; cliquer le document principal pour montrer les en-têtes de requête et de réponse.
5. **DNS** : enregistrements A/AAAA avec TTL, serveur DNS utilisé. Cliquer **Paquet UDP brut** : la requête de 29 octets en hexadécimal (en-tête, `07 example 03 com 00`, type, classe), puis la réponse.
6. **TLS** : TLS 1.3, suite de chiffrement, ALPN h2, chaîne de certificats jusqu'à la racine.
7. **HTTP brut** : Envoyer → la requête texte, la réponse brute, la délimitation du corps et la chronologie DNS → TCP → TLS → TTFB.

**2:15 – Un mauvais certificat (1 min)**
8. Ouvrir `expired.badssl.com` → page d'erreur « Certificat expiré » qui explique la cause (dates notBefore / notAfter).
9. Onglet **TLS** de l'inspecteur : « Non approuvé : CERT_HAS_EXPIRED » et l'alerte avec la date d'expiration.
10. Cliquer **Continuer quand même** → la page s'affiche mais la barre d'adresse devient **rouge**.
11. (Si le temps le permet) `self-signed.badssl.com` et `wrong.host.badssl.com` : alertes auto-signé et nom invalide.

**3:15 – Comparer les audits de sécurité (1 min 15)**
12. Onglet **Sécurité** sur les quatre sites et comparer les notes :
    - un site professionnel comme `github.com` : note élevée (HSTS, CSP, cookies protégés) ;
    - `example.com` : HTTPS mais presque aucun en-tête de sécurité ;
    - `localhost:5173` : HTTP, aucun en-tête : normal en développement, et la liste des correctifs à mettre en production ;
    - `mixed-script.badssl.com` : contenu mixte détecté, version de nginx annoncée.
13. Onglet **Serveur** sur `localhost:5173` → « Vite (serveur de dev) » ; sur `mixed-script.badssl.com` → nginx (en-tête `Server` et page 404).

**4:30 – Conclusion (30 s)**
14. Montrer le schéma de `docs/explications.md` : ce que fait Chromium et ce que j'ai écrit (DNS UDP, TLS, HTTP brut, audit).
15. Rappeler la sécurité du navigateur : sandbox, contextIsolation, certificat invalide refusé par défaut, jeton à usage unique.
