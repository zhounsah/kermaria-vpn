# Autorité de politique et révocation — contrat exécutable LAB_ONLY

6 novembre 2026. Base pilote vérifiée propre :
`95ed86191903a717cda8e63f9c945562b402d10a` sur `lab/p10-realdata-trial-01`.
Branche distincte : `codex/s12-independent-policy-authority-20261106`.
Toutes les modifications sont sous `crates/kvp-server/**`.

**Livraison : processus d'autorité et client consultatif réels, protocole mTLS
et persistance testés localement. Autorité indépendante provisionnée : non
acquise. Admission produit : NO-GO, plan 503 et activation indisponible.**
OpenVPN est en standby à la demande de l'utilisateur ; aucune intégration,
nouvelle campagne native ou modification du pilote n'est engagée à la remise.

## Frontières de confiance

```mermaid
flowchart LR
    I[Émetteur externe : clé privée hors moteur et autorité] -->|publication Ed25519| P[Éditeur mTLS épinglé]
    P --> A[Processus kvp-policy-authority-lab]
    F[Checkpoint externe : révision et digest] --> A
    A --> J[Journal propre signé et exclusif : sync avant ACK]
    R[Lecteur mTLS distinct] -->|nonce et tuple de politique| A
    A -->|observation signée et nonce| R
    R -.-> M[Moteur : raccordement absent]
    O[Propriété OS et identité protocole complètes : absentes] -.-> M
    M --> D[Plan 503 : aucun Connected]
```

Le binaire ne charge aucun `PolicySource`, journal moteur, grant de banc ou
fixture installée. Il ne possède que la clé privée **TLS** de son endpoint.
La clé d'émetteur est publique et explicitement provisionnée dans `Config`.
La réutilisation de cette clé comme clé TLS Ed25519 est refusée, y compris
pour PKCS#8 v1. Les rôles lecteur/éditeur ont deux pins DER distincts ; le
certificat serveur ne peut être l'un de ces deux certificats.

La séparation des processus ne prouve pas la séparation des comptes,
permissions, machines, supports de sauvegarde ou opérateurs. Les tests
génèrent leur propre PKI et leur propre émetteur éphémère. **Ces fixtures
exercent le composant ; elles ne deviennent pas une autorité indépendante
du produit.** Aucun émetteur ou checkpoint externe réel n'est provisionné.

## Document signé et publication

`Statement`, `Publication`, `Checkpoint`, `Config`, `Request` et `Reply` sont
les types sérialisables du contrat, dans `src/policy_authority_lab.rs`.
Tous refusent les champs inconnus ; les champs de structures dupliqués
sont refusés. `Statement` contient exactement :

| Champ | Contrat |
| --- | --- |
| `version`, `mode` | `1`, `LAB_ONLY` |
| `authority_id`, `organization` | Portée exacte de la configuration de confiance |
| `revision` | Non nulle, strictement croissante à chaque changement |
| `policy_sha256` | SHA-256 minuscule des octets exacts de politique v2 |
| `previous_sha256` | Digest du document d'autorité précédent ; 64 zéros pour le premier |
| `publication_id` | Identifiant d'idempotence de 64 caractères hexadécimaux ; jamais réutilisé dans l'historique |
| `issued_at`, `expires_at` | Secondes UTC ; durée positive au plus 300 secondes |
| `revoked_certificates` | Au plus 64 empreintes DER, sans doublon |

`Publication.document` transporte les octets UTF-8 exacts du JSON, sous forme
de tableau d'octets JSON. `signature` contient la signature Ed25519 de :

```text
KERMARIA-POLICY-AUTHORITY-LAB-1\n<octets exacts du document>
```

La signature est vérifiée par `ring`, sans primitive maison. L'autorité
atteste un couple révision/digest et sa liste de révocation ; elle ne parse
pas la politique v2 ni ses grants/ACL. Une future intégration doit vérifier
séparément cette politique avec `VerifiedPolicy`, puis imposer l'égalité
exacte du couple. Le nonce de consultation n'est pas une signature d'issuer :
sa liaison à la requête est protégée par le canal mTLS authentifié.

Seul l'éditeur épinglé peut envoyer `publish`. Une publication nouvelle doit
être fraîche, chaînée au dernier document et porter une révision supérieure
et un instant d'émission non décroissant. Une révision identique avec des
octets différents est une équivocation refusée. Une republication identique
du document/signature courants et encore frais renvoie `unchanged`, sans
nouvelle écriture. Un ancien document est refusé même s'il fut valide.
La signature, la portée ou la chaîne invalides ne consomment aucune révision.

## Persistance et plancher de révision

L'opérateur doit fournir un journal **préexistant non vide**, contenant une
suite de publications signées sérialisées canoniquement, chacune suivie de
LF. Le processus ne crée, ne remet à zéro, ne tronque ni ne répare ce fichier.
`Config.checkpoint` exige une révision non nulle et le digest du document
correspondant ; cette entrée exacte doit exister dans l'historique validé.
Ce checkpoint doit provenir d'un autre domaine de confiance que le journal.

L'ouverture conserve un verrou durant la vie du processus : partage interdit
sous Windows ; `flock` Linux sur ext2/3/4 ou tmpfs seulement. Le montage
Windows 9p de WSL est refusé comme support de journal. Fichiers non réguliers,
lien symbolique final Linux et reparse point final Windows sont refusés.
Le journal est borné à 16 Mio et relu avant les opérations ; une modification
détectée empoisonne l'instance. Linux compare également l'inode/dev du chemin
au handle. Toute entrée partielle, CRLF ou divergence empêche la reprise.

Une publication est écrite et `sync_all` réussit avant l'ACK. Une erreur
d'écriture/synchronisation interdit tout ACK et toute lecture positive dans
l'instance. Après crash, un enregistrement complet signé peut être retrouvé
sans avoir été acquitté ; sa republication est idempotente. Une écriture
partielle bloque le redémarrage. Aucune réparation automatique n'est livrée.

**Limite fondamentale :** le journal protège le plancher entre redémarrages
ordinaires. Restaurer un ancien journal complet valide est détecté seulement
si le checkpoint indépendant a été avancé au-delà de cette copie. Restaurer
ensemble journal et configuration ancienne reste indétectable ici. Aucun
service externe de plancher, TPM, consensus, support anti-restauration ou
avancement automatique du checkpoint externe n'est implémenté. Un stockage
local, même signé, ne prouve pas cette indépendance. La survie à une coupure
matérielle et les restaurations de VM ne sont pas qualifiées.

## Consultation et révocation

Seul le lecteur épinglé peut envoyer `observe`. Il fournit organisation,
révision, digest de politique, empreinte DER du sujet et nonce hexadécimal.
`LabClient::observe` génère un nonce aléatoire neuf par appel. Le serveur
exige sa dernière publication fraîche et le couple de politique exact ;
absence, expiration, rollback d'horloge détecté ou stockage incertain
refusent la consultation positive. Une borne monotone évite de recréditer
du temps à l'intérieur de l'instance. Une horloge fiable après reboot reste
une dépendance externe.

La réponse `current` signifie uniquement « dernière publication reçue ici
encore fraîche, sujet absent de sa liste ». Elle n'accorde aucun droit et
ne démontre ni existence du sujet dans la politique ni possession de clé,
principal Kermaria, session VPN ou ressources OS. `revoked` est un refus
explicite pour le sujet. Si le lecteur ou l'éditeur lui-même figure dans la
dernière liste, son opération est refusée. Le lecteur vérifie signature,
nonce, portée, temps, révision/digest, checkpoint et cohérence de la réponse.
Aucune observation ne doit être mise en cache comme permis.

L'actualité est celle de la **dernière publication reçue**, sous durée
signée courte. Une nouvelle révocation conservée chez l'issuer mais jamais
livrée n'est pas détectable avant expiration de cette durée. Le composant
ne prouve donc pas un flux continu d'issuer ni la connaissance instantanée
de toutes les révocations. Aucune révocation CRL/OCSP globale de PKI ou de
principal n'est revendiquée. Pas de fallback sur le journal moteur.

## Transport et exploitation locale

Le binaire requiert :

```text
kvp-policy-authority-lab --lab-only LAB_ONLY --config CHEMIN_JSON
```

Le fichier de configuration suit exactement `Config` : identifiants de
portée, clé publique Ed25519 brute 32 octets, checkpoint, journal, chemins
absolus vers certificat serveur DER, clé TLS PKCS#8 et CA clients DER,
puis pins des deux rôles. Leur protection et la protection des répertoires
parents sont des prérequis de provisionnement, non une garantie du lecteur
de fichiers. Aucun secret ni exemple de clé active n'est livré.

Le binaire choisit un port UDP éphémère sur `127.0.0.1` et annonce une ligne
JSON de readiness avec `activation=unavailable`. L'API `bind` refuse toute
adresse non loopback. TLS 1.3 avec certificat client obligatoire, validation
de chaîne/période/EKU par rustls et pin de rôle applicatif ; ALPN exact
`kvp-policy-authority-lab/1`, aucune donnée 0-RTT. Le client vérifie aussi
le nom `localhost`, la chaîne et le pin DER du serveur. Une connexion
transporte une seule requête JSON, un flux bidirectionnel et zéro flux
unidirectionnel. Messages bornés à 64 Kio ; document signé à 8 Kio.

Les attentes réseau ont un budget total de trois secondes. Les lectures et
`sync_all` sont des appels OS synchrones : ce timeout ne garantit pas leur
préemption si le noyau ou le disque bloque. La boucle est sérialisée et
n'apporte aucune garantie de disponibilité contre un acteur local hostile.
Les événements JSON bornés incluent opération/rôle/résultat et métadonnées
de la révision signée, sans clé, DER, nonce ou document brut. Le journal
signé conserve les identifiants de publication ; l'audit stderr n'est pas
un service d'audit externe durable.

Le processus s'arrête par terminaison de son propriétaire ; aucun service
SCM, installation, récupération distante ou endpoint administratif HTTP
n'est ajouté. Un arrêt/crash ferme le handle de journal et libère l'écoute.
Les tests récoltent leurs seuls enfants. Le support Windows Server 2025
et une installation sous compte de service séparé restent à vérifier.

## Raccordement produit maintenu fermé

Le module n'est installé dans aucun `StatusService`, `PlanningAuthority`
ou `ProviderRuntime`. Il n'offre ni `ResourceSnapshot`, réservation OS,
autorisation OpenVPN, libération HOLD ou état `Connected`. Le chemin public
conserve 503. Réutiliser une fixture ou le journal moteur pour combler les
entrées absentes est interdit par ce contrat.

Avant un raccordement : provisionner et attester identité/émetteur/checkpoint
indépendants, définir la livraison et fraîcheur continue des révocations,
lier chaque génération mTLS au principal et au protocole, conserver les
routes/ACL exactes, puis prouver la propriété commune des ressources et le
retrait sûr. Toute VM reste soumise aux contrôles identité, isolation,
BitLocker, checkpoint et rollback. Aucun de ces contrôles VM n'est prétendu
exécuté dans ce lot. HOME.BZH, hyperviseurs globaux et 10E sont exclus.

Les résultats, échecs et révisions de test figurent dans le
[bilan local](POLICY_AUTHORITY_RESULTATS_20261106.md).
