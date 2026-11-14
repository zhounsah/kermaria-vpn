# Résultats G0–G8 SSL/TLS — 14 novembre 2026

**Résultat : certificats 90 jours réellement utilisés sur le canal mTLS de gestion ; TLS 1.3/mTLS/ALPN observés sur TCP 443 entre les deux VM Windows. Verdict global PARTIAL, aucune clôture VPN E2E.**

Worktree `.codex/worktrees/ssl-tls-primary-20261114`, branche `feat/ssl-tls-primary-20261114`, départ `1a6bfdb8`. Les quatre documents de mission préexistants ont été préservés. Aucun changement de production, SRV-24/25, AD CS, modèles, GPO, réseau physique ou pilote ; QUIC conservé et développement gelé.

## Matrice mesurée

| Gate | Verdict | Preuve obtenue et limite |
| --- | --- | --- |
| **G0** | **PASS natif certificats/mTLS gestion** | Clés P-256 non exportables utilisables sous SYSTEM, chaînes/CRL valides, EKU et SAN ; bascule effective des deux identités et du pin ; anciens certificats conservés. |
| **G1** | **PARTIAL natif TLS, BLOCKED_EXTERNAL pour VPN** | `198.18.10.1:443` réellement écouté ; client `198.18.10.2`, TLS 1.3, ALPN `kermaria/3`, certificats 90 jours et capture de 19 paquets TCP 443. Diagnostic utilisant le vrai transport mais **zéro grant, aucun fabric, admission refusée**. Diagnostic, tâche et règle retirés ensuite ; aucun listener VPN permanent 443 qualifié. |
| **G2** | **BLOCKED_EXTERNAL** | Agent TLS principal déployé, profil local préparé avec nouvelle identité et TCP 443 ; état réel Idle, aucune IP VPN ni route par défaut. Politique de données valide et autorisation du profil manquent ; IP/routes/DNS/ICMP/TCP/UDP VPN et rollback de ces effets non qualifiés. |
| **G3** | **PARTIAL natif contrôle** | Rotation administrative auditée, nouvelle approbation, CAS managed et génération 1→2 ; scope, journaux et révision desired/applied/observée 10 conservés. Console actuelle rendue dans Edge, API réelle : « Révision 10 confirmée par le poste », sans erreur JavaScript ni UI-MOCK. Ancienne identité cliente : HTTP 403. Moteur de données admis et révision signée jusqu'à celui-ci non qualifiés. |
| **G4** | **PARTIAL** | Reprise réelle du WSS après bascule/redémarrages ; correctif de nettoyage Always On intégré et tests ciblés sur doubles. Pas de démarrage machine, coupure/révocation et reprise d'un VPN TLS admis. |
| **G5** | **PASS_LOOPBACK uniquement** | Fabric/ACL/hubs couverts par la campagne Rust locale ; aucune recette L2 Windows. NDIS/WDK/phase 10 gelés. |
| **G6** | **PARTIAL code/loopback** | CONNECT explicite borné, sans authentification, testé avec TLS 1.3 synthétique, refus 407/403 et délais. Non exposé dans le profil : interface/exclusions de routes/conflits restent à raccorder. WSS données et proxy authentifié non implémentés. |
| **G7** | **NOT_TESTED natif** | Les tests locaux HA restent des processus et un oracle simulé. Consensus distribué, témoin/fencing indépendants, failover et débits VPN TLS non qualifiés. Aucun débit du vSwitch présenté comme débit VPN. |
| **G8** | **NOT_TESTED** | Aucun nouveau MSI ; dernier MSI préservé. Packaging final et passerelles distinctes OpenVPN/SSTP attendent les dépendances natives ; aucune interopérabilité déduite du TLS propriétaire. |

## Migration PKI réellement appliquée

- Serveur : SHA-256 `2B8870B077DA114AD0CE7B6832B674085DB35CCA451DF61F400ACAB01DBFAF66`, expiration **12 février 2027 à 09:26:19 CET**.
- Client : SHA-256 `9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED`, expiration **12 février 2027 à 09:26:06 CET**.
- Les clés ont signé puis vérifié un challenge de possession sous LocalSystem, sans export privé et sans signature de politique. Les DER publics et preuves SYSTEM sont dans `certificates/`.
- Le renouvellement avait cassé le validateur CRL : il exigeait un seul certificat par CN. Il sélectionne maintenant l'empreinte configurée, conserve tous ses contrôles et accepte la coexistence des feuilles. Les deux tâches LAB sont revenues à `ok`. Aucune échéance CA n'a été modifiée.
- Le nouveau certificat serveur possède un **SAN DNS sans SAN IP**. Le service exige désormais explicitement le SAN DNS configuré ; le contrôle historique SAN IP demeure pour les configurations sans nom DNS. Aucun wildcard ni repli sur CN n'est accepté. Le client utilise `wss://KVP-MCTRL-LAB.lab.home.bzh:5089/...` ; une entrée hosts strictement LAB, sauvegardée et réversible, résout ce nom vers `198.18.10.1`. Aucun DNS de production n'a été modifié.
- La nouvelle identité a suivi les API normales : révocation logique de l'ancienne approbation, dépôt du CSR public existant, approbation du certificat AD CS émis, puis rotation CAS du binding managed. Aucun journal n'a été édité ou réinitialisé. La génération managed augmente ; le scope et la configuration 10 demeurent.
- Le service agent réel utilise les nouvelles empreintes et remonte une observation WSS récente. La sonde indépendante a vu le certificat serveur exact, TLS 1.3/`http/1.1`, et le certificat client exact. GET sans upgrade : **400 pour la nouvelle identité admise, 403 pour l'ancienne**. Le 400 ne constitue pas une preuve WSS ; celle-ci vient du worker réel. Sans certificat et avec l'ancien pin serveur, les essais ont échoué.

Le certificat historique reste cryptographiquement valide et conservé pour retour arrière ; son 403 est un refus d'autorisation applicative, pas une révocation AD CS. Les sauvegardes des paramètres contenant des secrets restent dans les invités sous ACL privées, jamais dans Git. Les anciennes clés/certificats n'ont pas été supprimés.

## TCP 443 : portée exacte

Le diagnostic utilise `Endpoint::bind_certified_windows_lab`, CNG et les identités AD CS réelles, avec IP source autorisée et TTL maximal de 300 secondes. TLS 1.3, mTLS et `kermaria/3` ont été observés ; mauvais pin, mauvais ALPN, TLS 1.2 et certificat absent ont échoué. L'en-tête KVP3 porte `org-lab`/`speed8-l3` et un nonce, mais `accept(&[], ...)` refuse toute admission. Le journal serveur rapporte `Unauthorized` ; aucun état Connected n'est publié.

La capture `.pcapng` confirme TCP 443 uniquement entre les deux adresses LAB ; TLS 1.3 vient de la sonde, pas d'une inférence à partir du numéro de version des records capturés. **Limite CRL :** base vérifiée par WebPKI, précontrôle Windows de la feuille attendue pour base/delta ; contrôle delta par connexion et révocation à chaud du serveur TLS non qualifiés. Aucun contournement de révocation n'a été ajouté pour ces essais.

L'agent Windows TLS principal `9c84be9c` est déployé : DLL SHA-256 `A679128B0851BDA463DCB92F4D2A8E86037196C18197532F912F55C7E810BED0`. Le profil `speed8-l3` référence désormais le nouveau certificat et TCP 443. Cette préparation ne renouvelle ni l'autorisation locale signée expirée ni la politique Rust. Son état effectif reste Idle et il ne possède pas `10.254.88.2`.

## Blocage externe maintenu

La politique Rust conservée **rev2 est signée mais expirée** ; l'ancienne identité est dans `revoked_subjects`. La nouvelle approbation mTLS de gestion ne crée aucun droit de données. Aucun signataire rev3 n'a été relancé, aucune clé privée extraite, aucun nouveau journal anti-rejeu créé pour remplacer l'ancien. La fixture rev7 n'a pas servi d'autorisation. Les recettes VPN admises, la performance et les dépendances G2/G4/G7/G8 restent bloquées par l'autorité de données, en plus des manques techniques de la matrice.

## Commits et vérifications

| Commit | Livraison |
| --- | --- |
| `686327ae` | Rotation officielle de certificat managed, callback chaîne/CRL, identité serveur DNS exacte, réparation de sélection CRL et preuve SYSTEM. API déployée, DLL SHA-256 `3BFC3C17F6BDC62DF7866E7E10591CDF4E38A3DF7C0BDBC399F1C91BE183FE76`. |
| `9c84be9c` | CONNECT borné et diagnostics TLS natifs. Agent TLS issu de ce commit déployé ; archives de diagnostic identifiées séparément par empreintes. |
| `f8f09da0` | Correctif Always On antérieur intégré : délai de nettoyage après panne et pas de second teardown concurrent. |
| `8570415f` | Correctif Web antérieur intégré : acquittement conservé distinct d'une observation actuelle concordante. |
| `1ccfdbf6` | Correctif NRPT antérieur intégré : instantanés indépendants des tableaux du fournisseur. |

Les trois derniers correctifs sont validés sur le code local ; ils ne sont pas présentés comme une activation native supplémentaire. La campagne globale de clôture a été exécutée une seule fois : **Rust workspace 202 réussites, 0 échec, 4 ignorés**, build workspace réussi ; **Web 68/68 et build réussi** ; build agent Release avec `-warnaserror`, sélection de protocole, 112 assertions multiprotocoles, transport L3, Always On et réseau sur doubles réussis. Les suites ciblées DNS/rotation API et CONNECT passent. Aucun lint strict global vert n'est revendiqué ; les alertes préexistantes du bilan `RESULTATS_SSL_TLS_20261114.md` n'ont pas été masquées.

QA Web : Edge headless via Playwright, desktop 1440×1000, plugin Browser absent. Le bundle local courant a utilisé l'API réelle par le relais PowerShell Direct déjà autorisé ; le jeton opérateur protégé préexistant a été réutilisé sans nouvelle copie depuis l'invité. Identité de page, contenu significatif, choix du poste, état concordant, absence d'overlay et d'erreur JavaScript vérifiés ; captures dans `web/`. Le relais est fermé. Ce contrôle en lecture seule ne qualifie pas une nouvelle publication de politique de données.

## VM et conservation

À la demande de l'utilisateur, **KVP-SPEED8-SERVER-20261110 et KVP-NATIVE-WIN-GW-20261110 sont Off** ; client et contrôleur restent Running pour la migration TLS. L'arrêt Windows a été confirmé à 10:27 après `InitiateShutdown(Force=false)`, retour 0. Les VMId, isolement, checkpoints et absence de travaux concurrents connus ont été vérifiés ; aucune coupure forcée, restauration de checkpoint ni modification de cluster globale. Voir `vm-shutdown.json`.

Les ressources de diagnostic 443 et le filtre de capture ont été retirés ; les binaires actifs API/agent et les identités 90 jours restent en place. Les anciens binaires, configurations et certificats sont conservés pour un retour arrière par réapprobation normale de l'ancienne identité, puis restauration contrôlée du runtime. **Ce rollback complet n'a pas été exercé**, aucun checkpoint restauré et aucun effacement d'historique proposé. Une première suppression de la nouvelle sortie `.codex/certs90-api`, après contrôle de l'archive à conserver, a été rejetée avant exécution : `blocked by policy`, sans autre motif. Les cibles anciennes déjà refusées n'ont pas été retentées. Voir `cleanup-retained.json` ; aucun espace libéré revendiqué. Les artefacts et caches restent sous le projet ; aucun MSI créé ou remplacé.

Preuves : [dossier daté](evidence/certs90-g0-g8-20261114/), [verdict vérifié](evidence/certs90-g0-g8-20261114/verification.json), [canal réel](evidence/certs90-g0-g8-20261114/migration/verify-new-channel.json), [sondes 5089](evidence/certs90-g0-g8-20261114/native/management-probes.json), [sondes 443](evidence/certs90-g0-g8-20261114/native/tls443-probes.json), [capture](evidence/certs90-g0-g8-20261114/native/tls443.pcapng).

Vérification hors ligne : `python lab/ssl-tls/verify_certs90_evidence.py`. Les scripts de migration sont gardés contre réexécution sur un état différent ; ils ne doivent pas être relancés aveuglément. La prochaine action externe décisive est la livraison d'une politique de données courante, approuvée et signée, avec une autorisation du profil TLS actualisé ; la prochaine recette sera alors G1/G2 Windows admis, avec trafic authentifié, refus et retrait OS exact.
