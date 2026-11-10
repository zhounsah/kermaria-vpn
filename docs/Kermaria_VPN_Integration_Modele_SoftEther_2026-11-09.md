# Kermaria VPN — intégrer la souplesse de connexion de SoftEther VPN

**Spécification d'implémentation / passation Codex — 9 novembre 2026 (Europe/Paris)**  
**Statut :** préparation technique ; **aucune modification du dépôt ni déploiement effectué** depuis cette conversation.  
**Dépôt cible :** `C:\Users\zhounsah\Documents\Dev\Kermaria VPN` (copie courante à auditer avant toute modification).  
**Référence comportementale :** SoftEther VPN Stable 4.44 build 9807, tag `v4.44-9807-rtm`.

## Mission opérationnelle

Dans le **dépôt existant** Kermaria VPN, réaliser une expérience de connexion aussi souple que SoftEther :

1. Un administrateur crée plusieurs ports d'écoute pour un serveur, avec port et protocole explicites (`QUIC/UDP`, `TLS/TCP`). Chaque listener a un statut réel (`starting`, `listening`, `failed`, `draining`), une adresse de liaison, des compteurs et une erreur exploitable.
2. Le client possède une liste d'endpoints, tente en priorité QUIC et utilise **automatiquement** TLS/TCP si le chemin UDP est injoignable. Le même numéro de port peut être ouvert en TCP et en UDP ; les canaux sont indépendants.
3. **Les deux transports transportent exactement les mêmes objets de session et trames L2/L3**. Ils passent par le même moteur de contrôle d'accès, le même Virtual HUB et les mêmes politiques : pas de duplication de logique VPN.
4. Après changement de Wi-Fi, d'adresse ou de réseau, le client reprend une connexion, réauthentifie ou reprend une session seulement si le serveur l'autorise, rétablit les routes/DNS, et remonte un état fidèle à l'utilisateur.
5. L'administration Web affiche le port, le protocole, l'IP de liaison, le transport réellement utilisé par chaque session et les causes d'échec. Configuration versionnée, validée puis activée atomiquement, journal d'audit.
6. Préserver L2 natif par défaut, L3, organisations, hubs, VLAN, RBAC, politique Ed25519, identité mTLS, Windows Service, client WinUI, et projet HA SRV-24/SRV-25. Le produit reste générique, self-hosted et multi-organisations ; **aucune adresse HOME.BZH en valeur par défaut**.

Ne pas porter tel quel le protocole binaire SoftEther ni encapsuler `vpnserver.exe` : on reprend son **comportement**, pas son wire format historique. Toute copie de code nécessite l'analyse séparée des licences et notices Apache 2.0.

## Contraintes non négociables

- Lire avant toute modification les versions **actuelles** de `AGENTS.md`, `docs/*.md`, `backlog/LOTS_CODEX.md`, `docs/ETAT_IMPLEMENTATION.md`, et l'état de Git. Les anciennes notes ne font pas foi pour le HEAD courant.
- **LAB_ONLY** par défaut ; aucun bind sur IP de production ni NAT/pare-feu/bridge/GPO/AD modifié sans autorisation distincte. Ne pas arrêter, remplacer ni perturber SoftEther, SRV-24, SRV-25, UCG-Fiber ni les autres services existants.
- TLS 1.3, vérification serveur stricte (nom + chaîne ou ancrage explicitement autorisé), authentification mutuelle ou mécanisme équivalent validé par le modèle du projet ; jamais de `insecure_skip_verify`, secret en dur, chiffrement optionnel ou 0-RTT d'authentification.
- **Pas de downgrade silencieux** : un échec de certificat, authentification, politique ou version bloque la connexion ; seule une défaillance de connectivité QUIC/UDP peut déclencher la tentative TLS/TCP, avec la même sécurité.
- HA : garantir un seul propriétaire de bridge L2 pour un hub/VLAN (fencing / exclusivité) ; ne pas prétendre à une session transparente entre deux nœuds sans preuve.
- Aucun port TCP de secours ne doit être annoncé comme compatible avec un proxy HTTP d'entreprise sans implémenter et tester explicitement `HTTP CONNECT`.

## Système à intégrer dans les crates existantes

Avant création de nouveaux modules, rechercher les abstractions existantes et les étendre :

- `kvp-transport-quic` : garder le transport QUIC, configurer le `bind`, exporter le transport neutre vis-à-vis des sessions ; vérifier la bibliothèque QUIC réellement utilisée dans `Cargo.lock`/sources.
- `kvp-protocol` / `kvp-core` : créer ou réutiliser une enveloppe applicative **versionnée** pour contrôle, données L2/L3, heartbeat, erreur, reprise de session, MTU et métriques. Valider tailles et ordre.
- `kvp-server` : gestion des listeners multiples, validation atomique des binds, supervision, authentification unique, `SessionManager` indépendant du transport et association au hub faite exclusivement par le serveur.
- Nouveau `kvp-transport-tls-tcp` **seulement si** aucune abstraction existante ne peut être réutilisée : transport TLS fiable sur TCP avec tramage par longueur et limites strictes ; découper le décodage de trames et les contrôles des bytes/frames.
- Service Windows et API de contrôle : démarrage, arrêt, drainage, changement de listener sans tuer les sessions existantes, health-checks, RBAC, audit et erreurs de conflit de port.
- Agent client Windows : sélection d'endpoints, reconnexion/backoff borné, choix QUIC → TCP/TLS, politique de proxy explicite, télémetrie et statuts vrais. Adapter la couche Wintun/NDIS sans précipiter le pilote natif non qualifié.

### Contrat de configuration cible (illustratif ; à adapter au schéma existant)

```yaml
schema_version: 1
transport:
  listeners:
    - id: quic-4433
      enabled: true
      type: quic_udp
      bind: 127.0.0.1
      port: 4433
      certificate_ref: lab-server-identity
    - id: tls-4433
      enabled: true
      type: tls_tcp
      bind: 127.0.0.1
      port: 4433
      certificate_ref: lab-server-identity
  client:
    attempts:
      - type: quic_udp
        priority: 10
      - type: tls_tcp
        priority: 20
    allow_transport_fallback_on: [timeout, connection_refused, network_unreachable]
    forbidden_fallback_on: [invalid_server_certificate, authentication_denied, policy_denied, protocol_version_mismatch]
```

Ce fichier est un **contrat cible**, pas une configuration prête à installer. Prévoir validation de ports `1..65535`, interdiction de doublons sur la paire `(adresse, protocole, port)`, conflits de sockets, et refus des configurations ambiguës. Mettre le client et le serveur en défaut fermé en cas de configuration invalide.

### Contrat de données partagé entre transports

Un seul `SessionId`, `AuthenticatedPrincipal`, `OrganizationId`, `HubId`, `PolicyRevision`, `TransportStatus`, `LogicalPortId`. Les transports ne décident ni de l'organisation ni du hub à partir de données client non vérifiées.

`Transport` : `connect`, `send_frame`, `recv_frame`, `heartbeat`, `close`, `metrics`, `path_state` ; encapsulation de la data-plane séparée de l'API d'administration. `SessionManager` : état `unauthenticated → authenticated → attached → active → draining/closed`; reprise authentifiée et bornée, sans acceptation automatique d'un ancien jeton. Les messages de contrôle et les trames L2/L3 sont typés et séparés ; protection stricte du MTU et des tailles.

### Sémantique de reconnexion

1. Tentative QUIC vers endpoint choisi, avec certificat et ALPN attendus.
2. En cas de *transport indisponible* seulement : délai borné puis TLS/TCP au même endpoint ou endpoint alternatif déclaré.
3. En cas d'échec **de confiance** ou de **politique** : état bloqué/erreur ; jamais de fallback qui contourne le contrôle.
4. Transport secondaire : revalider l'identité et le contexte de session ; nouvelle session si reprise non éligible. Les trames L2/L3 ne doivent jamais passer d'une organisation à une autre.
5. En perte de liaison : fermer/drainer proprement, état `reconnecting`, backoff exponentiel plafonné avec jitter, rétablissement adapter/routes/DNS, métriques d'interruption.
6. UDP/TCP peuvent coexister sur le même numéro de port. Pas de prétendue compatibilité HTTP/SSTP/OpenVPN/SoftEther sur ce port sans implémentation dédiée.

## Jeu de tests d'acceptation (tests obligatoires sur réseau de labo isolé)

| ID | Test | Résultat attendu |
|----|------|------------------|
| T01 | Écoute QUIC/UDP `4433` | Ouverte, client L2/L3 échange des paquets réels |
| T02 | Deux listeners `4433` QUIC/UDP + TLS/TCP | Les deux écoutent simultanément sans conflit |
| T03 | QUIC/UDP bloqué, TCP/TLS autorisé | Connexion VPN établie et transport reporté `tls_tcp` |
| T04 | UDP rétabli | Reconnexion sur QUIC selon politique, sans oscillations excessives |
| T05 | Certificat serveur invalide, QUIC accessible | Refus définitif, pas de bascule TCP |
| T06 | Authentification/politique refusée | Aucun paquet de données ni autre tentative contournant le refus |
| T07 | Mauvais ALPN/version et tailles L2/L3 invalides | Refus typé sans panic ni fuite |
| T08 | Changement d'adresse IP client pendant un ping | Reconnexion contrôlée ; mesures perte / reprise |
| T09 | Passage réseau entre deux hubs/organisations | Refus des trames hors autorisations |
| T10 | Suppression d'un listener chargé | Drainage, sessions observables, aucune interruption des autres listeners |
| T11 | Port déjà occupé / redémarrage service | Erreur explicite et rollback atomique de config |
| T12 | Kill du serveur actif en labo + reprise vers secours | Pas de double bridge et reprise documentée avec perte mesurée |
| T13 | Wi-Fi / 4G / proxy HTTP CONNECT (si implémenté) | Échec explicite si non pris en charge ; succès seulement si réellement testé |
| T14 | Mode L2 : ARP / DHCP / VLAN allowlist ; mode L3 : ping + routes | Prouver sur de vrais systèmes/VM, pas seulement in-memory |
| T15 | Débit 1/2,5/10 Gb/s selon capacité du banc | Rapporter throughput utile, CPU, pertes, RTT, taille de trame, transport et version |

Tests non-régression : `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`; builds Windows, tests de service et certificats, validation des API RBAC, **si les outils existent réellement**. Ne pas déclarer les builds/tests OK sans logs.

## Découpage en commits intégrables

1. `transport: define shared session and frame interfaces` ; tests du contrat.
2. `server: add validated multi-listener manager` ; tests conflits, bind et reload.
3. `transport: implement TLS/TCP fallback` ; tests TLS/mTLS, segmentation, frames.
4. `client: add bounded QUIC-first fallback and reconnect` ; tests réseau et refus de downgrade.
5. `admin: expose listener CRUD and live transport status` ; RBAC + audit.
6. `lab: add end-to-end SoftEther-like acceptance suite` ; rapport comparatif, rollback et logs.

Ne pas merger tant que des tests substantiels échouent. Ne pas déployer sur SRV-24/SRV-25 pendant ce lot.

## Commande de démarrage dans Codex (sur le PC qui possède le dépôt)

« Ouvre `C:\Users\zhounsah\Documents\Dev\Kermaria VPN` et lis intégralement les consignes du dépôt. Implémente le comportement décrit dans `Kermaria_VPN_Integration_Modele_SoftEther_2026-11-09.md` par commits successifs, dans une branche de fonctionnalité, en conservant tous les mécanismes qui marchent déjà. Commence par inventorier la version/branche, les crates, le moteur QUIC existant, les commandes de test et le code du service Windows. Ne touche ni à SoftEther ni aux serveurs réels. Ajoute les vrais tests E2E L2/L3 et leurs preuves. Termine par diff, résultats des builds/tests et limites restantes. »

## Références techniques

- SoftEther Stable 4.44 : https://github.com/SoftEtherVPN/SoftEtherVPN_Stable/tree/v4.44-9807-rtm
- Chemin handshake/signature/authentification/welcome : `src/Cedar/Protocol.c`
- Encapsulation HTTP de négociation et format de `PACK` : `src/Mayaqua/Network.c`
- Trafic tunnel, keepalive, canaux TCP supplémentaires : `src/Cedar/Connection.c`
- Accélération UDP : `src/Cedar/UdpAccel.c`

**Précision :** ces références expliquent le fonctionnement SoftEther ; elles n'autorisent pas à présenter le protocole Kermaria comme compatible avec le client SoftEther existant.
