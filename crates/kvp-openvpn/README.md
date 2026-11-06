# OpenVPN TUN/L3 — contrôle management expérimental

> **Admission Kermaria v2, worktree distinct du 6 novembre 2026 :** le mode
> `policy-v2` réutilise le vrai vérificateur Ed25519, les bindings/ACL et le
> journal Kermaria, revalide la révocation et détient un propriétaire Windows.
> 89 tests OpenVPN et 25 tests policy réussissent ; mauvaise signature refusée
> nativement sur les deux VM privées. La preuve positive TLS/AES/état échoue,
> sans trafic acquis sur ce chemin ; aucune session mTLS du moteur ni autorité
> indépendante. **Produit et tunnel positif de cette tranche NO-GO.**
> [Code, preuves natives et limites exactes](PRODUCT_AUTHORITY.md).

> **Reprise Rust Windows maintenue sous bail, 6 novembre 2026 :** collecte
> management horodatée avant libération HOLD et filtre de preuve `tls13`
> corrigé. Rapport, prévol, résultats natifs et limites dans
> [le bilan local](WINDOWS_RUST_DURABLE_20261106.md). Les campagnes historiques
> ci-dessous gardent leur périmètre propre ; aucune admission produit ajoutée.

> **Rust Windows Community HOLD natif DEV :** un lanceur distinct `lab-probe`
> réutilise le prévol, épingle les quatre DLL importées du payload Community,
> crée le vrai enfant suspendu dans son Job et authentifie le canal management.
> HOLD, PID, arrêt, mauvais mot de passe, échéance et morts backend/propriétaire
> sont qualifiés sur la seule VM DEV serveur, avec baselines restaurées.
> Aucun `hold release`, tunnel, autorité produit ou `Connected` moteur n’est
> acquis. [Contrat et preuves exactes](WINDOWS_RUST_COMMUNITY_HELD_20261106.md).

> **Community Windows natif DEV, 6 novembre 2026 :** un banc PowerShell distinct
> a observé TLS 1.3/AES-256-GCM, TUN L3 sur TAP-Windows6 et ICMP 3/3 dans les
> deux sens entre les seules VM DEV privées autorisées, ainsi que le rejet
> d'une mauvaise empreinte serveur. Aucun gate Rust ou état produit n'est levé.
> Voir [commandes, retour au baseline et limites](WINDOWS_NATIVE_LAB_20261106.md).

> **Contrôleur Rust actif LAB_ONLY, 6 novembre 2026 :** un chemin distinct
> `supervisor::active_lab`, compilé par `lab-probe`, vérifie une autorité
> éphémère Ed25519, la configuration scellée et le binaire ouvert avant de
> libérer HOLD. Le banc exige TLS 1.3, TUN/L3, ICMP et restauration réels,
> sans commandes management Python. `supervise`, `HeldBackend`, `run` et
> l'admission produit conservent leur refus. Voir [contrat actif](RUST_ACTIVE_LAB.md).

> **Cycle Linux réellement partagé en Rust :** `supervise` et `HeldBackend`
> utilisent les mêmes primitives de lancement, configuration memfd scellée,
> provenance PID/UID/image/netns, délai absolu et arrêt vérifié. Un essai natif
> lance le vrai OpenVPN TUN configuré en HOLD ; les échanges management passent
> par Rust et reste en HOLD. Voir [preuves historiques](RUST_SUPERVISOR_LAB.md).

> **Banc natif Linux TUN/L3 indépendant :** deux vrais OpenVPN Community externes
> échangent sous TLS 1.3 dans des namespaces neufs, avec routes privées `/32`,
> ICMP bidirectionnel et baselines restaurées. Les deux essais opt-in restent
> distincts de l'admission Kermaria ; voir [contrat, commandes et limites](NATIVE_TUN_LAB.md).

> **Sprint 12.5, attachement à la création du 6 novembre 2026 :** le faux
> backend épinglé exerce `PROC_THREAD_ATTRIBUTE_JOB_LIST` avec
> `STARTUPINFOEXW` / `CreateProcessW`, en réutilisant `KillJob`.
> Mort du propriétaire, arbre descendant et rollback sont testés nativement.
> Le code de lancement n'est compilé que dans le binaire `test-backend` ;
> `supervise` reste `Unsupported`, y compris avec cette feature.
> La garantie forte pour une interruption interne à `CreateProcessW` demeure
> non qualifiée. Voir [contrat documenté, preuves et limites](WINDOWS_ATOMIC_JOB.md).

> **Sprint 12.5, prévol Windows du 6 novembre 2026 :** ajout d'un gate
> `windows_preflight` sans exécution et d'un Job Object natif qualifié sur
> faux backend. Les deux entrées de supervision restent `Unsupported`.
> Voir [garanties, blocages et tests exacts](WINDOWS_PREFLIGHT.md).
> Le listener exclusif est désormais non héritable dès sa création ; les
> sockets acceptées repassent en mode bloquant avant lecture bornée de HOLD.

Ce module autonome implémente une passerelle management de refus par défaut.
Il ne permet **aucune admission**. Il traite les
notifications `CLIENT`, refuse CONNECT et REAUTH et demande la fermeture
immédiate en cas de REAUTH. Une commande écrite n'est pas une confirmation de
son exécution. Les événements exposés ne contiennent aucun environnement ni
secret. Les entrées sont bornées ; toute erreur met fin au traitement.

Le décodeur `client_auth` traite chaque bloc CONNECT/REAUTH jusqu'à `ENV,END`
avant décision. Il borne lignes et nombre de variables, refuse les champs
dupliqués, troncatures, empreintes mal formées et blocs imbriqués, et extrait
uniquement `tls_digest_sha256_0` sous forme de 32 octets. L'organisation est
fournie séparément par l'appelant : ni CN, ni organisation provenant du flux,
ni état management ne sont pris pour une identité. L'interface `Authority`
reçoit ces données **non attestées** ; ses seuls résultats sont `Unavailable`,
`Denied` ou `Revoked`. Même pour un double qui retourne `Revoked`, la seule
réponse est un refus à motif constant, puis `client-kill` en cas de REAUTH.
Les erreurs de parsing ou le rejeu d'un couple CID/KID ferment le traitement ;
l'appelant doit alors arrêter le backend. Le suivi anti-rejeu est borné à 4096
couples et à la durée de cette instance de traitement : il n'est ni persistant,
ni une preuve de non-rejeu après reconnexion. Les événements d'audit ne
contiennent ni digest ni variables d'environnement.

Cette interface n'est pas une autorité de politique : aucune vérification de
grant signé, de révocation continue ou d'application route/ACL n'est raccordée.
Elle ne prouve ni que le serveur a réellement vérifié le certificat, ni que
le management provient d'un processus authentique et d'une configuration sûre.
La présence d'un digest ne déclenche jamais `client-auth-nt` ; aucune commande
positive n'est implémentée. Le traitement `run` conserve l'autorité indisponible
par défaut. Le superviseur Linux utilise ce chemin ; le banc Windows reste
consultatif. Les essais d'autorité et de management sont réalisés sur doubles.

Les [notes management OpenVPN 2.7.8](https://github.com/OpenVPN/openvpn/blob/v2.7.8/doc/management-notes.txt)
spécifient les commandes `client-deny`, `client-auth-nt` et le fait qu'un refus
de REAUTH n'éteint pas immédiatement l'ancienne clé. Les
[options TLS 2.7.8](https://github.com/OpenVPN/openvpn/blob/v2.7.8/doc/man-sections/tls-options.rst)
décrivent l'export des empreintes. OpenVPN Community est distribué sous GPLv2
avec les exceptions précisées dans son [fichier de licence](https://github.com/OpenVPN/openvpn/blob/v2.7.8/COPYING) ;
aucun code OpenVPN n'est incorporé ici.

Le superviseur `supervisor::supervise`, compilé uniquement sous Linux, lance un
processus externe sur configuration **LAB_ONLY de confiance**, crée un sous-répertoire
privé et une socket Unix, puis vérifie via `SO_PEERCRED` le PID et l'UID de
l'enfant. Il impose `management-client`, `management-client-auth`,
`management-hold` et `management-query-passwords` : il ne libère jamais
l'attente, ne fournit aucun identifiant et ferme sur une demande `PASSWORD`.
Une notification `HOLD` reconnue produit `ManagementHoldObserved` sans valider
une connexion. L'événement `ProcessStarted` contient le PID de l'enfant.
Perte du flux, erreur, sortie
prématurée ou délai entraînent l'arrêt et la récolte de l'enfant. Le processus
est aussi arrêté par un garde de portée en cas d'erreur ou de panique normale ;
`management-client` demande à OpenVPN de quitter à la perte du canal.

Le parent de socket doit être un répertoire existant appartenant à l'utilisateur
effectif, sans permissions groupe/autres. Le binaire et le fichier de configuration
doivent être approuvés et contrôlés par l'appelant : ils ne sont ni authentifiés,
ni analysés ; pas de daemonisation, scripts, plugins, sous-processus, changement
de canal ou de compte. Le contrôle du PID/UID et des permissions n'isole pas un
administrateur ni un processus hostile de même UID ayant accès au répertoire ;
les chemins parents doivent eux aussi être fiables. Un budget absolu du canal ferme
le superviseur même si le serveur est sain, sans renouvellement par le trafic. Un changement d'UID du backend est
refusé. L'arrêt vérifié concerne le processus enfant uniquement, sans supervision
d'un service externe ni de descendants. Ce superviseur n'est pas disponible sous Windows.

## Sonde Windows LAB_ONLY

`windows_probe::probe` lance un exécutable de confiance avec le seul argument
`--version`, sans configuration, port ni secret. Il attend une sortie normale ou
impose un délai, puis demande la terminaison et attend la fin du processus. Les
événements indiquent le démarrage, le délai et la sortie observée ; le contenu
de sortie est ignoré. Le garde de portée tente aussi `kill` et `wait` lors d'une
erreur ou d'une panique récupérable. Les tests Windows lancent uniquement un
exécutable fictif. Le chemin du binaire est fourni par l'appelant ; sa signature,
son identité, sa version, et son comportement effectif ne sont pas vérifiés.

Ce n'est pas un superviseur opérationnel OpenVPN : `supervise_backend()` renvoie
`Unsupported` sans lancer de processus ni créer de socket. Le management OpenVPN
documenté utilise TCP ou les sockets Unix disponibles selon la plateforme ; TCP
est en clair. Sous Windows, un accès restreint à loopback ne suffit pas à lui seul
à authentifier le pair. Il reste à concevoir et qualifier un canal management
local authentifié, la protection des éventuels secrets hors ligne de commande,
l'authenticité du binaire et de la configuration, ainsi que la résistance aux
courses de lancement et aux autres processus locaux. Aucun named pipe management
OpenVPN n'est supposé disponible. Il faut aussi vérifier le mode TUN, la PKI/CRL,
le binding d'identité/politique et les ACL avant tout lancement effectif.

La sonde n'utilise pas de Job Object : une terminaison brutale du superviseur ne
garantit pas l'arrêt de l'enfant, et les descendants ne sont pas supervisés. Les
garanties de nettoyage ne couvrent que le processus enfant et les chemins où le
garde s'exécute. Elle ne valide aucun service Windows, pilote ou tunnel.

`provenance::correlate` est un précontrôle testable sur photographie TCP
déclarative : il exige un tuple IPv4 loopback, une ligne établie unique pour
l'orientation client → serveur, le PID attendu et une observation fraîche.
Il ne lit pas la table TCP de Windows et n'est raccordé à aucun listener. Il ne
prouve ni l'origine ou l'exhaustivité de la photographie, ni l'identité du
processus, ni l'absence d'une réutilisation de PID ou d'une course après lecture.
`Candidate` ne déverrouille pas `supervise_backend()` et n'autorise aucune
commande management. Le futur collecteur devrait notamment être relié à la
socket acceptée et au handle du processus détenu, échouer fermé si la table est
incomplète ou inaccessible, et démontrer une protection adaptée aux autres
processus locaux. Une correspondance PID seule ne suffit pas comme preuve.

`windows_tcp_observation::observe` complète ce modèle par une collecte Windows
réelle : `GetExtendedTcpTable` lit les connexions IPv4 et leurs PID de contexte
de bind ; les extrémités sont extraites du `TcpStream` déjà accepté, et le PID
vient du `Child` dont le handle est encore détenu et dont la sortie est vérifiée
avant et après collecte. Table excessive, instable, inaccessible, tronquée,
tuple non loopback, processus terminé, ligne absente, ambiguë ou attribuée à un
autre PID : erreur. Le résultat ne contient pas les autres lignes système.

Cette observation reste consultative et n'ouvre pas le superviseur. La table est
un instantané : elle ne lie pas atomiquement le processus à l'usage ultérieur du
socket. Le PID indique le contexte du bind, pas nécessairement le détenteur
courant ; duplication/héritage de handle, fermeture et réutilisation du tuple,
et interférence privilégiée ne sont pas exclues. L'écouteur, son exclusivité
`SO_EXCLUSIVEADDRUSE`, l'authentification du serveur auprès d'OpenVPN, l'identité
et l'intégrité du binaire/configuration restent non établis. Le maintien d'un
handle et les deux contrôles d'existence ne rendent pas ces opérations atomiques.
Ni l'admission ni une commande management ne découlent d'un résultat positif.
Un test Windows utilise deux faux processus et une écoute éphémère 127.0.0.1 pour
comparer les observations au comportement de la table OS ; il ne teste pas OpenVPN.

`windows_lab::ExclusiveLabListener` crée un socket TCP IPv4 éphémère limité à
`127.0.0.1` et applique `SO_EXCLUSIVEADDRUSE` avant `bind`. Le banc
`observe_and_stop` prend possession d'un processus LAB_ONLY déjà créé, attend un
pair avec délai borné, appelle le collecteur natif puis ferme le socket et arrête
et récolte cet enfant, y compris si l'observation échoue. Il n'échange aucun
octet, ne lance pas de programme et ne libère aucun `management-hold`. Son résultat
reste consultatif. Tests Windows : faux backend, mauvais pair, délai, signalisation
du handle enfant après arrêt et refus d'un bind concurrent `SO_REUSEADDR`.

Ce banc n'établit pas une identité stricte : la réservation exclusive protège
l'adresse d'écoute, mais ne prouve pas l'identité du connecteur ni celle du
serveur vu par OpenVPN. L'instantané PID garde les courses indiquées ci-dessus ;
aucun mécanisme de secret management, de signature/configuration ou de Job Object
n'est raccordé. Un arrêt brutal du superviseur et ses descendants ne sont pas
couverts. `windows_probe::supervise_backend` reste `Unsupported` : il ne faut pas
utiliser ce banc pour exécuter OpenVPN jusqu'à obtention de ces garanties.

`windows_lab::observe_hold_and_stop` étend ce banc consultatif : il accepte un
enfant LAB_ONLY déjà lancé et n'envoie aucune commande management. Après une
première corrélation TCP, il lit au maximum 16 lignes bornées, accepte seulement
`INFO` puis le format reconnu de `HOLD`, et effectue une seconde observation TCP
sur le même socket et le même handle enfant. Les notifications CLIENT, demandes
de mot de passe et messages inattendus sont refusés. Un délai commun à
l'acceptation et à la lecture est recalculé à chaque octet ; la collecte Windows
est synchrone, donc le retour et le nettoyage ne constituent pas une échéance
temps réel stricte. Sur chaque chemin de retour ordinaire, le socket est fermé et
l'enfant arrêté et récolté ; les erreurs d'arrêt sont remontées.

Un HOLD est une déclaration du pair, pas une preuve que sa configuration le
maintient réellement en attente. Les deux photographies PID ne suppriment ni les
courses, ni les risques d'héritage ou duplication de socket ; le serveur vu par
le pair reste non authentifié. L'appel ne lance pas OpenVPN, n'atteste pas de
binaire et ne constitue pas une supervision management sécurisée. Les tests
Windows utilisent le faux backend : HOLD, notification interdite, format et
taille invalides, silence, flux lent, mauvais pair et arrêt de l'enfant. Aucun
OpenVPN Windows réel, mode TLS, TUN, profil ou tunnel n'est testé par ce banc.

Références Windows : https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable
et https://learn.microsoft.com/en-us/windows/win32/api/tcpmib/ns-tcpmib-mib_tcprow_owner_pid

Sources : https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt
et https://github.com/OpenVPN/openvpn/blob/master/doc/interactive-service-notes.rst

La configuration, le mode TUN, la PKI/CRL, les ACL, la version du binaire et
le respect effectif des options ne sont pas vérifiés. Le superviseur ne lance
pas de socket réseau lui-même ; aucun service réel n'a été démarré dans les tests.
La primitive `run` peut toujours recevoir un flux de l'appelant ; dans ce cas
celui-ci reste responsable de l'authentification et de l'arrêt du backend.

L'admission positive exige encore une identité de certificat attestée par le
backend, une politique signée courante et anti-rejeu, le binding explicite
organisation/session/route, la révocation continue, l'application des ACL et
la preuve de fermeture. Un résultat management ne constitue pas une preuve de
trafic. Aucun code OpenVPN n'est incorporé ; aucune interopérabilité réelle ni
qualification Windows n'est revendiquée.

Les tests de supervision utilisent un binaire fictif activé par la feature
`test-backend` : `cargo test --manifest-path crates/kvp-openvpn/Cargo.toml
--features test-backend --offline`. Ne jamais utiliser ce binaire comme serveur.

Protocole : https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt

## Lecture consultative d'état management

`state_probe::query` envoie uniquement `state` et exige une réponse bornée avec
un état connu suivi de `END`. Il ne conserve ni adresses, ni description, ni
autres champs. Il refuse les notifications intercalées, les états inconnus,
doublons et troncatures ; l'appelant conserve le même lecteur tamponné après
`END`, doit protéger le canal, imposer les délais et arrêter le backend en cas
d'erreur. `BackendState::Connected` rapporte uniquement une chaîne fournie par
le backend : aucune identité, politique, révocation, ACL, interface TUN ou trafic
n'est attesté. La fonction n'est pas raccordée au superviseur produit.

Le 6 novembre 2026, un prévol WSL Ubuntu-26.04 a trouvé `ip`, `openssl`, `ping`
et `/dev/net/tun`, mais aucun `openvpn` installé accessible par le PATH ni paquet
OpenVPN installé constaté. Une procédure CA antérieure avait été refusée ; elle
n'a pas été relancée ou déplacée. Aucun namespace de test, CA ou certificat,
processus OpenVPN, tunnel ou trafic n'a été créé pour cet incrément. La lecture
`state` a été testée sur fixtures exclusivement, pas sur un vrai backend. Un
futur essai TLS/TUN isolé exige un Community maintenu et qualifié, une voie PKI
distincte effectivement autorisée, une isolation vérifiée et un nettoyage des
processus, interfaces, routes, namespaces et secrets constaté. Un handshake de
laboratoire ne constituerait pas une admission Kermaria sans profil et grants
signés, identité et révocation raccordés.

## Lecture de la version management

`version_probe::query` émet la seule commande `version` et lit une réponse
bornée, sans changement de configuration ni autorisation. Les messages `INFO`
et `HOLD` sont ignorés ; un événement `CLIENT` ou toute autre ligne inattendue
arrête la lecture afin de ne pas ignorer une demande d'admission. Les doublons,
réponses tronquées et caractères de contrôle sont refusés. L'appelant doit
prévoir des délais de lecture et d'écriture et arrêter le backend en cas d'erreur.
Le lecteur tamponné est emprunté : après la réponse, l'appelant doit réutiliser
ce même lecteur pour ne pas perdre les notifications déjà reçues après `END`.
La réponse est déclarative : elle ne prouve pas l'identité du binaire, une
version maintenue, l'authenticité du canal ni l'interopérabilité. Cette fonction
n'est pas raccordée aux superviseurs. Les tests utilisent exclusivement des
réponses fictives inspirées du format documenté, sans binaire OpenVPN.

Le projet officiel publie les sources Community sous GPLv2 et fournit une
signature GnuPG : https://openvpn.net/community-docs/sig/. La commande `version`
et sa réponse sont décrites dans https://github.com/OpenVPN/openvpn/blob/master/doc/management-notes.txt.

## Test opt-in du binaire Community réel — LAB_ONLY

Le 6 novembre 2026, l'archive officielle `openvpn-2.7.8.tar.gz` (SHA-256
`c070d1d2440b5a6fca6c2c68645c98cd492116ac36ef4f0946177115532c8e36`)
a été obtenue avec sa signature depuis
https://build.openvpn.net/downloads/releases/. La signature GnuPG est valide
avec la sous-clé `33DA8C9EAE0EAE8C73172C10822F6DF096D04874` de la clé primaire
`F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`, dont l'empreinte a été comparée à
https://openvpn.net/community-docs/sig/. GnuPG signale une confiance locale
non établie : l'association à OpenVPN repose sur cette comparaison publiée.
Licence de la source : GPLv2. Aucun code ou binaire tiers n'est ajouté ici.

Une compilation Linux WSL a réussi dans bubblewrap `--unshare-all`, avec `/usr`
en lecture seule et un espace jetable `/lab` ; le namespace réseau ne contenait
que loopback, sans route IPv4 externe. Les paquets de compilation ont été
extraits dans le LAB sans installation ; leurs SHA-256 ont été comparés aux
index Ubuntu locaux et les `InRelease` correspondants vérifiés avec la clé
d'archive Ubuntu. Configuration : `--disable-lzo --disable-lz4 --disable-dco
--disable-plugins --disable-unit-tests`. Le binaire obtenu avait le SHA-256
`41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b` ;
`--version` a affiché `OpenVPN 2.7.8 x86_64-pc-linux-gnu`, OpenSSL 3.5.5 et
`enable_management=yes`. Aucune unité de test OpenVPN, aucun tunnel, service,
profil, certificat, CA ou échange management n'a été exécuté.

Le test Linux ignoré par défaut `real_openvpn_version` requiert explicitement
`KVP_OPENVPN_REAL_VERSION=LAB_ONLY`, `KVP_OPENVPN_BINARY` absolu,
`KVP_OPENVPN_BINARY_SHA256` et `KVP_LAB_HOST_NETNS` (valeur de
`readlink /proc/self/ns/net` **avant** isolation). Lancer seulement dans un
namespace réseau et de montage jetable, avec binaire/dépendances accessibles en
lecture seule, `/proc`, `/usr/bin/sha256sum` et `/usr/bin/timeout` :

```sh
cargo test --offline --manifest-path /repo/Cargo.toml --test real_openvpn_version \
  -- --ignored --exact official_openvpn_version_in_isolated_namespace
```

Le test compare le namespace courant à l'identifiant d'hôte fourni, n'accepte
que l'interface loopback et aucune route IPv4, et refuse les routes IPv6 actives
autres que l'hôte loopback. Il contrôle ensuite l'empreinte déclarée puis exécute
uniquement `--version` avec un délai de cinq secondes. Les variables sont des
entrées d'opérateur : ces contrôles ne prouvent pas à eux seuls l'origine du
binaire, l'intégrité des bibliothèques, l'isolement des montages ou l'absence
de course de remplacement. Le hash ci-dessus identifie ce build précis, non
une valeur reproductible garantie pour tous les builds. Le résultat est limité
à la version du binaire réel ; aucune interopérabilité management ni connexion
VPN n'est démontrée.

### Échange management réel en hold — LAB_ONLY

Un test opt-in Linux distinct, `tests/real_management_hold.rs`, démarre le
binaire Community 2.7.8 identifié ci-dessus en namespace bubblewrap séparé,
sans interface autre que loopback, sans route IPv4 et sans `/dev/net/tun`.
La configuration est fournie par arguments, sans fichier de profil ni CA :
`--dev null --tls-client --peer-fingerprint ... --pull --auth-user-pass --bind
--route-noexec --ifconfig-noexec --management <socket> unix
--management-client --management-hold --management-query-passwords`.

L'empreinte est celle du certificat **public d'exemple** `server.crt` présent
dans l'archive officielle vérifiée ; aucun certificat ou clé n'est généré ou
fourni au processus. Aucun endpoint distant n'est configuré, aucun identifiant
n'est fourni. `--management-query-passwords` reporte la demande éventuelle
d'identifiants après le hold ; le test ne libère jamais ce hold. L'empreinte
publique de test ne constitue aucune identité autorisée pour une connexion.
OpenVPN documente l'usage de `--peer-fingerprint` à la place d'une CA :
https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/.

Le test exige `KVP_OPENVPN_REAL_VERSION=LAB_ONLY`, l'identifiant du namespace
hôte, le chemin absolu du binaire et le SHA-256 précis du build qualifié
`41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b`.
Il vérifie la provenance locale de la socket Unix par `SO_PEERCRED` (PID et
UID du processus lancé), attend `HOLD`, envoie uniquement `version` via
`version_probe`, puis ferme le canal sans `hold release`. Il vérifie la sortie
du processus dans un délai borné, l'absence des marqueurs `CONNECTED` et
`Initialization Sequence Completed` dans ses sorties bornées, et la suppression
de la socket et de son répertoire. Sur erreur, le garde tente kill/wait.

Exécution opt-in dans le même environnement bubblewrap en lecture seule que
pour le test de version précédent :

```sh
cargo test --offline --manifest-path /repo/Cargo.toml --test real_management_hold \
  -- --ignored --exact real_management_version_in_hold --nocapture
```

Résultat observé le 6 novembre 2026 : `HOLD`, `OpenVPN 2.7.8`, management `6`,
processus sorti avec code 0 après fermeture du canal, socket et répertoire
supprimés. Deux essais préalables sans `--management-query-passwords` ont expiré
avant ouverture management ; la source indique que la demande d'identifiants
précède alors l'ouverture du canal, cause probable du blocage observé. Un essai
antérieur sans mode TLS avait été refusé par OpenVPN ; aucun
mode cryptographique déprécié n'a été activé. Ce résultat ne démontre aucune
authentification TLS, révocation, admission, route, trafic ni état connecté.
Les contrôles de namespace et de hash restent tributaires de l'environnement et
des variables de l'opérateur ; la confiance dans les bibliothèques et l'absence
de modification concurrente doivent être assurées par le montage LAB en lecture
seule. Ce test ne déverrouille aucun superviseur produit.

### Superviseur Linux avec le binaire réel — LAB_ONLY

Le test opt-in `real_supervisor_hold` utilise `supervisor::supervise` et le même
binaire 2.7.8 épinglé, les mêmes variables et le même isolement bubblewrap que
le test réel précédent. Il crée dans `/tmp` une configuration 0600 contenant
`dev null`, `tls-client`, l'empreinte publique d'exemple de l'archive signée,
`pull`, `auth-user-pass`, `bind`, `route-noexec` et `ifconfig-noexec`. Aucun
fichier certificat/clé/CA, identifiant ou endpoint distant n'est fourni.
Le superviseur ajoute lui-même les options management ci-dessus.

```sh
cargo test --offline --manifest-path /repo/Cargo.toml --test real_supervisor_hold \
  -- --ignored --exact real_supervisor_observes_hold_and_cleans_up --nocapture
```

Le 6 novembre 2026, ce test a observé le démarrage, `SO_PEERCRED` vérifié,
`HOLD`, puis une erreur de délai d'inactivité suivie de l'arrêt et de la récolte
du processus. Il a contrôlé l'absence de son PID dans `/proc`, puis l'absence
de socket et répertoire résiduels. Le délai est volontaire : il ne représente
pas une sortie normale OpenVPN. La commande `version` n'est pas envoyée par ce
test ; le test `real_management_hold` ci-dessus couvre cet échange distinct.
Le mode OpenVPN ici est un client TLS maintenu en attente : il ne démontre pas
le traitement `CONNECT`/`REAUTH` par un vrai serveur. Ces refus restent vérifiés
sur doubles. Aucun `hold release`, `Connected`, authentification, trafic ou
service produit n'est revendiqué ; ce test ne vérifie pas l'identité de la
configuration au-delà des préconditions du LAB ni la protection contre un
opérateur du même UID ou privilégié. Le nettoyage de la socket repose toujours
sur un garde dont les erreurs ne sont pas remontées en dehors du test.
