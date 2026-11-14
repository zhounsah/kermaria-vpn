# Résultats du lot SSL/TLS — 14 novembre 2026

**Actualisation native :** voir [la recette certificats 90 jours et G0–G8](RESULTATS_G0_G8_SSL_TLS_20261114.md) : nouvelles identités actives sur WSS mTLS, TLS 1.3/mTLS/ALPN mesurés sur TCP 443 en diagnostic sans grant, agent TLS principal déployé. Admission VPN E2E toujours bloquée par la politique de données ; le bilan ci-dessous conserve le lot initial de code/loopback.

**Résultat : réorientation implémentée et transport TLS testé localement avec trafic Ethernet et IPv4 dans le moteur réel. Recette native Windows non exécutée ; phases 11/12 ouvertes ; aucun déploiement en production.**

Dépôt : `C:\Users\zhounsah\Documents\Dev\Kermaria VPN`. Base vérifiée : `main` / `a01b299e330907735b4c538e26e4c592884cccea`. Branche de livraison : `feat/ssl-tls-primary-20261114`, worktree `.codex/worktrees/ssl-tls-primary-20261114`. Les modifications préexistantes de `main` sont conservées.

## Résultat fonctionnel du code

TLS/TCP est sélectionné directement par les chemins Windows L3 actif et L2 LAB KVP3. TCP 443 est proposé par défaut ; les endpoints TLS explicites conservent leur port et leur ordre. Une erreur d'authentification, de révocation ou d'admission est terminale, sans repli QUIC. Le code du moteur QUIC est conservé ; les tests historiques qui ciblent ce moteur l'appellent désormais explicitement.

Le serveur candidat crée une configuration initiale TLS seulement si aucune configuration existante n'est fournie ; un port absent signifie 443. Les fichiers administrateur existants ne sont pas écrasés. Le mode Windows LAB `kermaria/3` est disponible sur TLS avec CRL obligatoire et le même périmètre d'adresses isolées. Le canal L2 LAB `kermaria-lab/3` reste distinct. La console propose TLS/TCP 443 pour les nouveaux listeners.

Le chemin Windows actif conserve sa validation X.509 et sa révocation en ligne. Les adresses 198.18/15 nécessitent une autorisation LAB signée et non expirée ; cette restriction est explicitement transmise au transport TLS. Aucune protection cryptographique n'est désactivée.

## Vérifications réellement exécutées

Les sorties complètes sont dans [evidence/ssl-tls-20261114](evidence/ssl-tls-20261114/). `CARGO_TARGET_DIR`, `TMP` et `TEMP` ont été placés dans ce worktree ; `.codex/tmp` est exclu de Git et son ACL est limitée à l'opérateur, SYSTEM et Administrateurs. Aucun secret réel ni clé d'entreprise n'est inclus dans les preuves.

| Commande ou campagne | Résultat observé | Portée et limites |
| --- | --- | --- |
| `cargo test --workspace --locked` | 197 PASS, 0 échec, 4 ignorés | Campagne générale avant les derniers ajouts ciblés ; contient les tests QUIC historiques uniquement comme non-régression |
| `cargo test -p kvp-server --locked --bin kvp-server-active --test ssl_tls_defaults --test ssl_tls_fabric` | 7 PASS, 0 échec, 1 ignoré | Vérification finale après les derniers changements serveur ; aucun cumul avec le total précédent |
| `cargo test -p kvp-transport-quic --test tls_tcp --locked -- --nocapture` | 13 PASS | Vraies sockets TCP/TLS et PKI de test ; pas de carte réseau virtuelle |
| `cargo build --workspace --locked` final | PASS | Binaires Rust locaux, pas une installation ni un MSI qualifié |
| `cargo fmt --all -- --check` | PASS | Format Rust du lot final |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release --artifacts-path windows/client/.ssl-tls-primary-build` | PASS, 0 avertissement, 0 erreur | Agent Windows compilé |
| Agent `--protocol-selection`, `--tap-quic`, `--tap-frames` | PASS | Sélection, bornes du pont et doubles mémoire ; aucun pilote natif exercé |
| `L3ActiveTransport.Tests` | PASS | Validation locale adresses, nom, port, autorisation LAB et identité d'interface sur doubles |
| Client `--phase10d-service` | PASS | Doubles de service/driver et orchestration ; pas un service VPN natif |
| `AlwaysOn.Tests` | PASS, 0 échec de régression | Signature, identités, superviseur et 15 scénarios LAB_ONLY sur doubles ; pas un démarrage machine réel |
| Web `npm test` / `npm run build` | 67/67 PASS / PASS | Contrat simulé et build ; pas de test navigateur dans ce lot |
| Parseur PowerShell du prévol invité | PASS | Syntaxe seulement ; script non exécuté sur une VM |
| `git diff --check` | PASS avant commit | Aucun changement non lié intégré |

Les 13 tests TLS comprennent : négociation TLS 1.3 et ALPN Windows, admission KVP3, trois nouvelles connexions avec authentification complète, 1 Mio envoyé et reçu par connexion avec contenu vérifié et compteurs exacts, fermeture annulable, refus des certificats client révoqué/expiré/non fiable/absent/EKU incorrect, CRL expirée, nom serveur incorrect, TLS 1.2, ALPN historique, hub non autorisé et nonce nul. Les tickets TLS et données précoces restent désactivés ; aucune reprise cryptographique TLS n'est revendiquée.

Les deux tests du fabric emploient une vraie négociation mTLS sur TCP loopback et une politique de test réellement signée et vérifiée. Ils prouvent les transferts Ethernet bidirectionnels, le refus d'une ACL absente, l'isolation des hubs et un contrôle positif après les refus. La seconde recette traverse le routeur IPv4 entre deux hubs, avec ARP sollicité, ICMP aller/retour, réécriture MAC, TTL décrémenté, sommes de contrôle et erreur ICMP Time Exceeded sans transfert à l'autre hub.

**Limite des mesures :** l'écho synthétique de 1 Mio dans chaque sens dure environ 89 à 92 ms dans la dernière exécution loopback. Ce résultat n'est ni un débit VPN Windows, ni une mesure sous pertes, ni une qualification WAN. Les trames et paquets sont construits par le banc ; aucun adaptateur NDIS/Wintun ni table de routes Windows n'est utilisé par ces tests.

## Contrôle strict non satisfait

`cargo clippy --workspace --all-targets --locked -- -D warnings` échoue sur `clippy::too_many_arguments` dans `kvp-policy/src/lib.rs` (fonctions `propose_port_change` et `verify_and_commit_for_mode`). Le contrôle de la seule crate de transport échoue sur `large_enum_variant` dans `transport::Session` et `too_many_arguments` dans `build_server_endpoint`. Ces trois fichiers sont inchangés par rapport au HEAD de départ, vérifié par `git diff --exit-code HEAD -- ...` avant commit. Aucun réglage global de lint n'a été affaibli ; le contrôle strict reste en échec et n'est pas annoncé vert.

## Recette native et opérations externes

Aucun accès aux invités, aucune modification Hyper-V, aucune opération sur SRV-22, SRV-24/25, HOME.BZH, GPO, VLAN, magasins de certificats réels ou services SoftEther n'a été effectué. Les quatre VM évoquées pour la campagne sont KVP-MANAGED-CTRL-LAB, KVP-SPEED8-CLIENT-20261110, KVP-SPEED8-SERVER-20261110 et KVP-NATIVE-WIN-GW-20261110. Leur autorisation explicite pour cette nouvelle campagne a été demandée ; aucune réponse n'était reçue lors du bilan. Leur accès et leur état actuels ne sont donc pas vérifiés. Un refus historique n'est pas présenté comme un nouveau refus observé.

Restent à établir sur les binaires retenus : TCP 443 natif observé ; certificats AD CS et CRL base/delta actuelles ; refus/retrait après révocation réelle ; NDIS et Wintun avec trafic bidirectionnel réel ; routes/DNS exacts et rollback ; Always On avant session ; reprise après coupure et redémarrage ; débit, RTT, CPU et pertes ; HA deux nœuds/témoin avec fencing et transfert réseau. **Aucune sous-phase 11/12 n'est clôturée sur ces tests locaux.**

Le WSS existant est un canal de gestion avec proxy désactivé. Le transport de données WSS et HTTP CONNECT n'est pas implémenté par ce lot. Les passerelles OpenVPN/SSTP restent distinctes et non intégrées au produit ; aucune compatibilité directe du protocole TLS propriétaire n'est revendiquée. Voir [la qualification WSS/proxy et passerelles](QUALIFICATION_WSS_PROXY_20261114.md).

La prochaine action décisive est le prévol des deux invités Windows via le helper existant après confirmation du périmètre LAB, puis une recette TLS TCP 443 sur interfaces réelles et identités d'entreprise actuelles. Aucun besoin de modifier la production n'est déduit de cette étape.

## Artefacts et nettoyage

Les preuves publiques et les empreintes des binaires locaux sont conservées dans le dossier de preuves. Aucun nouveau MSI n'est créé ; le dernier MSI existant dans le dépôt de livraison local n'est pas touché. Les sorties Windows et Web temporaires sont exclues de Git.

Le contrôle d'exécution a rejeté, avant création du processus, la suppression de `windows/client/.ssl-tls-primary-build`, des sorties Web (`node_modules`, `.npm-cache`, `dist`) et ensuite de `target`, avec le texte `rejected: blocked by policy`. Aucun motif plus précis n'a été fourni et aucune nouvelle méthode de suppression n'a été utilisée pour ces cibles. La tentative Rust incluait la conservation de deux binaires vérifiés avant nettoyage ; le processus n'ayant pas démarré, cette copie n'a pas eu lieu non plus. Les binaires restent à leurs emplacements de build recensés dans `binary-hashes.json`.

Les sorties concernées restent sur place ; aucun espace libéré n'est revendiqué. Le relevé avant nettoyage donne 8 314 403 231 octets dans `target`, environ 19,7 Mo de sorties Windows et 116 Mo de dépendances/cache Web, plus le bundle Web. Les dépendances et sources préexistantes, les preuves et le dernier MSI n'ont pas été supprimés. Le graphe de lecture du transport a été rangé dans `.codex/analysis/transport-graph`, exclu de Git.
