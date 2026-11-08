# Service de commutation — LAB_ONLY

## Essai CDP séparés et CRL client

La fixture crée `server-a.der`/`server-a.key.der` et `server-b.der`/`server-b.key.der`, signés par la même CA avec un seul CDP respectivement sur les segments A et B. Pour présenter ces certificats sur leurs écoutes respectives, la commande accepte `--second-listen ADRESSE_B --second-server-cert CERT_B --second-server-key CLE_B` après les sept arguments habituels ; la paire est obligatoire dans cet ordre. Sans cette paire, le comportement historique sert le même certificat sur les deux écouteurs. Ne pas employer `server.der` historique pour résoudre le CDP de B.

Pour exiger la révocation X.509 des certificats clients lors de nouvelles connexions, configurer ensemble `KVPN_LAB_REQUIRE_CLIENT_CRL=LAB_ONLY` et `KVPN_LAB_CLIENT_CRL=<chemin de la CRL DER>`. L'absence, le contenu vide ou malformé et une configuration partielle échouent avant validation du journal de politique. Rustls vérifie la signature, refuse statut inconnu et certificats révoqués, et l'option `enforce_revocation_expiration` refuse un `nextUpdate` dépassé. L'événement `client_crl_mode` indique `enforced=true` après activation ; si les deux variables sont absentes, la compatibilité historique conserve la CRL client désactivée (`enforced=false`). Ne pas qualifier une recette de CRL client sans vérifier cet événement.

La CRL client est chargée une seule fois au démarrage : une modification du fichier n'est pas rechargée et ne ferme pas les sessions établies. `rustls-webpki` 0.103.16 lit `thisUpdate` mais ne le compare pas à l'horloge ; la validité de cette date, la fraîcheur et l'anti-retour arrière de la CRL demandent un contrôle externe. La CA éphémère ne conserve pas sa clé privée : actualiser sa CRL exige une nouvelle campagne. Utiliser la politique KVP3 pour la révocation applicative des sessions déjà établies ; aucun contrôle CRL ne doit être prétendu complet à chaud. Voir [preuve locale](../../lab/evidence/phase10-split-cdp/README.md).

Ce service est un prototype de plan de données. Par défaut il n'accepte que la boucle locale ; le mode `*_isolated_lab` ouvre explicitement une adresse `198.18.0.0/15` avec liste exacte des pairs dans un namespace ou des VM sans interface physique. Il vérifie les certificats TLS de chaque client et recherche dans une politique signée le triplet exact certificat, organisation et hub. Cette politique attribue aussi un seul port, un VLAN virtuel et une MAC source autorisée. Le client ne peut pas choisir son port. Les règles de remise sont directionnelles et refusées par défaut ; un hub appartient à une organisation. Le serveur commute en mémoire ; une section `router` signée active optionnellement le routage IPv4 entre hubs virtuels. Aucun bridge physique n'est créé.

### Routage IPv4 signé — incrément 11.2

Chaque interface `router` de la politique Ed25519 crée une route vers son préfixe directement connecté ; les voisins autorisés doivent correspondre à des MAC de ports signés du même hub et VLAN. Les permissions L3 sont directionnelles entre interfaces et portent sur leurs préfixes respectifs. Les règles L2 entre chaque client et le port routeur restent nécessaires dans chaque direction utile ; une permission L3 ne les remplace pas. Sans permission L2 ou L3 correspondante, la remise est refusée. Les préfixes qui se recouvrent et les interfaces créant une route par défaut `/0` sont refusés lors de la préparation, avant toute inscription de la révision. La même révision peut alors être corrigée et signée de nouveau.

Le test `signed_policy_controls_routes_acl_and_tenant_before_commit` exerce la vérification Ed25519, le journal, la préparation du moteur et ses décisions en mémoire : refus d'un binding d'une autre organisation, d'une route par défaut, de préfixes chevauchants, d'une interface d'ACL inconnue, d'un hub inconnu, d'une destination sans route et d'une ACL absente. La sortie positive observée est une sollicitation ARP, pas une livraison finale ni un ping OS. Ce changement n'ajoute ni routes statiques avec passerelle, ni DNS, ni configuration des routes Windows. Aucun déploiement ni trafic natif n'est établi par ce test ; l'actualisation d'une politique valide existante conserve le comportement de fermeture et reconnexion des sessions décrit ci-dessous.

## Admission simultanée — Core V0.1

Chaque écoute maintient au plus quatre négociations mTLS/KVP2/KVP3 en attente,
avec les délais du transport. Un pair dont l'en-tête reste incomplet ne monopolise
plus à lui seul l'admission des autres clients. Ce plafond est distinct du quota
signé `max_sessions`, toujours contrôlé au moment de réserver le port. Si les
quatre négociations sont occupées, les nouveaux pairs attendent une place ; ce
correctif ne constitue pas une protection complète contre la saturation.

`cargo test -p kvp-server --test dual_endpoint_security --locked` exerce ce cas
dans un test portable Windows/Unix, exécuté ici sous Windows GNU : deux identités
KVP3 distinctes, binding KVA3 conforme à la politique Ed25519, Ethernet synthétique
bidirectionnel, refus de périmètre,
de doublon et de quota, puis fermeture des négociations en cours et reconstruction
du pool après révocation signée. Les certificats sont des fixtures temporaires et
le réseau est la boucle locale ; ces tests ne qualifient ni NDIS ni un tunnel
Windows entre deux machines.

## Démarrage

```text
kvp-server-lab ADRESSE CERT_SERVEUR_DER CLE_PKCS8_DER CA_CLIENT_DER POLITIQUE_JSON SIGNATURE_ED25519 CLE_PUBLIQUE_ED25519 [--second-listen ADRESSE [--second-server-cert DER --second-server-key DER]]
```

`ADRESSE` doit désigner la boucle locale sauf si `KVPN_LAB_ALLOWED_PEERS` est défini avec une liste d'IP exactes `198.18.0.0/15` dans un laboratoire isolé ; l'adresse d'écoute doit alors aussi appartenir à cette plage. Avec `--second-listen`, les deux adresses IP doivent être explicites et distinctes ; les deux écoutes partagent la même politique et le même commutateur. READY suit les deux liaisons et la validation de configuration. Certificat serveur et CA client sont au format DER ; la clé serveur est PKCS#8 DER. Les fichiers de politique sont les octets JSON exacts, une signature Ed25519 détachée brute de 64 octets et une ou plusieurs clés publiques brutes Ed25519 concaténées (32 octets par clé, huit clés maximum). La clé publique et les fichiers de certificats doivent être sélectionnés et protégés par l'opérateur ; aucune identité ou clé n'est intégrée au binaire. `lab/linux/generer-identites-lab.py` fournit uniquement des identités **éphémères de laboratoire** ; le test `service_process.rs` en génère également.

La politique v2 est définie dans `kvp-policy` et affectée à une seule organisation configurée localement. Le document contient `organization_id`, `revision` strictement positive, `issued_at` et `expires_at` en secondes Unix, `revoked_subjects` (empreintes SHA-256 hexadécimales minuscules des certificats DER), ainsi que `lab_only`, quotas, bindings et règles. Chaque binding lie le certificat DER à organisation, hub, port, VLAN et MAC source. Chaque règle permet une direction entre deux ports du même hub ; tout le reste est refusé. Les documents v1 sont refusés.

Définir obligatoirement `KVPN_LAB_POLICY_ORGANIZATION`, `KVPN_LAB_POLICY_STATE` et `KVPN_LAB_POLICY_JOURNAL_KEY` avant le démarrage. Cette dernière variable indique un fichier distinct contenant exactement 32 octets aléatoires secrets ; ses permissions et sa sauvegarde doivent être protégées séparément du journal. Les clés de test ne servent que dans le laboratoire. Le second est un fichier de journal local dédié et persistant, dans un répertoire préexistant protégé par l'opérateur. Le moteur Linux le verrouille exclusivement, lie ses entrées à l'organisation et conserve l'empreinte du signataire de chaque révision, puis synchronise toute nouvelle révision avant son application. Chaque enregistrement authentifié par HMAC-SHA256 inclut le tag précédent : modification d'une entrée, mauvaise clé et suppression intermédiaire sont détectées. Un redémarrage avec les mêmes octets signés est permis ; une révision inférieure ou égale avec d'autres octets est refusée. Journal incomplet ou corrompu, verrou indisponible, écriture ou synchronisation impossible : refus fermé. Le journal et son répertoire doivent être protégés de la suppression, substitution et restauration ancienne. Sans ancrage indépendant, la suppression d'une fin de journal, sa restauration ancienne ou son remplacement par un fichier vide ne sont pas détectables ; un administrateur privilégié contrôlant aussi la clé ou le binaire peut contourner ce contrôle. Il dépend d'une horloge système fiable et d'un système de fichiers local assurant les synchronisations. La récupération d'un journal corrompu demande une procédure manuelle sécurisée ; ne jamais l'effacer comme simple réparation.

Le serveur observe les fichiers de politique et signature ; seule une nouvelle paire signée et valide est appliquée. Toute mise à jour acceptée ferme toutes les sessions avant remplacement de la configuration ; elles doivent se reconnecter. Les sessions sont aussi fermées à expiration, après le contrôle périodique d'une seconde, sous réserve d'ordonnancement, des opérations en cours et de fermeture du transport. Une révocation s'applique donc aux sessions actives. Les mises à jour invalides sont refusées sans changer la politique active. Les événements sont structurés, sans secrets. Les clés de signature et la clé de journal sont chargées au démarrage. La rotation de signature nécessite un redémarrage et une liste de confiance explicite : ajouter la nouvelle clé, émettre une politique de révision supérieure signée par elle, puis retirer l'ancienne clé et redémarrer. La révocation d'une clé retirée est testée et la révision reste monotone. La rotation de la clé HMAC du journal et la migration de l'ancien journal non authentifié ne sont pas implémentées. L'ancien format est refusé : ne pas le supprimer pour contourner le refus. Les certificats clients sont révoqués par empreinte DER dans une révision signée supérieure. Le stockage de révision existe sous Unix et Windows ; sous Windows, le fichier doit être préprovisionné dans un répertoire protégé et son ouverture est exclusive. La protection effective des ACL reste à vérifier sur la VM ; le service n'y est pas encore qualifié.

Un client de laboratoire doit effectuer le handshake de `kvp-transport-quic`, puis attendre `Session::await_admission()` avant d'annoncer une session active : le serveur n'admet la session qu'après avoir réservé le port et vérifié les quotas. `kvp-probe-lab` est un outil de test piloté sur stdin (`SEND HEX`, `RECV`, `CLOSE`) ; ses entrées/sorties sont des trames en mémoire et il ne configure aucune interface réseau.

Le serveur accepte aussi l'ALPN `kermaria-lab/3`, distinct de KVP2. La requête contient `KVP3`, version `u16` réseau 3, longueurs d'organisation et de hub sur un octet, nonce client non nul de 16 octets, puis les deux identifiants ASCII. Après mTLS, vérification de la politique et réservation exclusive du port, la réponse unique `KVA3` contient version 3, statut 1, deux octets réservés nuls, nonce, MAC, VLAN `u16`, port `u32`, révision `u64`, expiration Unix `u64`, identifiant de session serveur de 16 octets, SHA-256 du certificat client DER, longueurs puis identifiants. Les entiers sont en ordre réseau ; la partie fixe fait 102 octets et chaque identifiant 1–64 octets. Une erreur ferme la connexion sans réponse de succès ; une erreur d'écriture libère la réservation.

Ces champs proviennent de la politique v2 vérifiée, de la connexion mTLS et de la session réservée. La réponse est authentifiée par TLS au serveur ; elle ne prouve pas une vérification indépendante de la signature Ed25519 par le client. L'identité PnP n'existe pas dans la politique v2 et n'est pas attestée. Les clients de données doivent exiger explicitement l'ALPN V3 et vérifier le binding avant leur bail local ; aucun octet supplémentaire n'est ajouté à KVP2 et aucun repli automatique V3 vers V2 n'est mis en place. La fermeture lors d'un changement ou de l'expiration de politique, le délai de surveillance et les courses d'arrêt gardent leurs limites ci-dessus.

Dans une console, Ctrl+C déclenche la fermeture des sessions et des endpoints du moteur avant la sortie. Par défaut, stdin n'est pas utilisé pour l'arrêt. Le mode facultatif `KVPN_LAB_SHUTDOWN_STDIN=LAB_ONLY` lit au plus un octet sur stdin : `0x01` ou EOF demande le même arrêt du moteur ; un autre octet ou une erreur de lecture provoque une fermeture suivie d'une sortie en erreur. Toute autre valeur du paramètre est refusée, ainsi que son activation avec `KVPN_LAB_SERVER_KEY_STDIN=LAB_ONLY` : la clé et l'arrêt ne peuvent partager stdin. Un parent qui active ce mode doit conserver le pipe ouvert pendant l'exécution ; sa fermeture demande l'arrêt. Cette option ne configure ni service SCM ni routes. La réception par le service et la libération des sockets doivent encore être vérifiées sur Windows Server 2025 dans une VM autorisée.

## Bornes et événements

`GET /internal/v1/effective-sessions?organization=...` exige le jeton de
commande et la même organisation que le moteur. Pour chaque session admise,
`certificateThumbprint` contient le SHA-256 en hexadécimal minuscule du
certificat public présenté par cette connexion mTLS. L'empreinte est calculée
depuis le certificat authentifié par le transport, conservée avec la génération
de session, et non déduite du numéro de port. Si cette identité n'est pas
disponible, le champ vaut `null` ; aucun client ne doit alors être attribué.
La réservation n'apparaît pas comme session effective avant l'envoi réussi de
l'admission. Déconnexion, remplacement de politique et expiration retirent la
session ; une ancienne génération ne peut pas retirer la nouvelle. L'instantané
ne contient ni certificat DER, ni clé privée, ni identifiant client inféré.

La politique limite les sessions globales à 256 au maximum, la file de chaque session à 128 trames, les bindings à 256 et les règles à 4096. Le switch applique également les limites de ports, FDB et débit configurées par défaut. Une deuxième session sur le même port est refusée. Une file pleine provoque l'abandon de la trame et un événement, sans file infinie. La déconnexion retire la session et purge les MAC de son port, en conservant le port et ses ACL pour une reconnexion. Les événements JSON sur stderr indiquent ouvertures, refus, déconnexions, purge FDB et saturation, sans contenu de trame ni certificat.

Le flux fiable permet émission et réception simultanées via deux moitiés indépendantes. L'attente du premier octet d'une nouvelle trame n'impose pas le délai de cinq secondes ; une trame commencée doit terminer son cadrage dans ce délai. Un keepalive QUIC de cinq secondes maintient la session inactive ; un test la laisse inactive 35 secondes avant un nouvel échange. Aucun mécanisme de reconnexion automatique n'est implémenté.

## Tests et limites

`cargo test -p kvp-server -p kvp-switch -p kvp-transport-quic` exécute notamment un serveur et deux clients dans trois processus distincts sur loopback : échange bidirectionnel de trames de type ARP simulées, politique signée altérée, identité d'une autre organisation, usurpation de MAC, quota, déconnexion et reconnexion, purge ciblée de FDB et inactivité de 35 secondes. Les tests phase 5 couvrent aussi routeur, ARP sollicité, erreurs ICMP, intégrité du journal et collision avec les hubs administratifs. Le test Rust seul ne démontre pas un ping OS. Les campagnes [L2](../../lab/evidence/phase5-integrated-l2/README.md) et [L3](../../lab/evidence/phase5-integrated-l3/README.md) sur deux VM Linux apportent séparément ces preuves avec TAP, ARP, ping et captures.

Le service n'est pas utilisable en production : le mode non-loopback exige une configuration LAB_ONLY explicite mais ne prouve pas à lui seul l'isolation du système ; aucune PKI, rotation automatisée ou rotation de la clé HMAC du journal, protection externe du journal de révisions, stockage sécurisé des clés, API de gestion complète, défense anti-DoS globale ni pilote Windows. La négociation est traitée séquentiellement et une mise à jour interrompt la négociation en cours. La disponibilité sous charge n'est pas démontrée. Les sessions et compteurs sont volatils. Le service HTTP optionnel n'écoute que sur `127.0.0.1`, est limité à une organisation configurée et possède des jetons distincts pour lecture et commande. Sa seule mutation crée un hub L2 vide dans le Fabric via un journal local synchronisé ; elle ne crée ni port, ni ACL, ni interface physique. Voir [ADR-009](../../docs/ADR-009-CONTROLE-ADMIN-LAB.md).
L'[inventaire réel de l'autorité moteur](PROVIDER_AUTHORITY.md) observe les ports
et sessions détenus, sous politique vérifiée et journal courant. Sa portée reste
limitée aux ressources virtuelles configurées : la propriété OS et l'activation
provider demeurent indisponibles.

# Enrôlement manuel LAB_ONLY — Sprint 11.1

Le contrôle loopback authentifié accepte `POST /internal/v1/enrollments` avec
`organization`, `hubId`, `portId`, `vlanId`, `clientId`, `mac` (hexadécimal
minuscule séparé par `:`), `certificateThumbprint` (SHA-256 DER en hexadécimal
minuscule), `certificateDerBase64`, `acl` (tableau de `{fromPort,toPort}`),
`idempotencyKey` et `reasonHash`. Les ACL sont directionnelles. Le VLAN doit
être celui, unique, des ports signés du hub ; pour le premier port d'un hub
administratif vide, il est explicite et l'ACL doit être vide. La réponse 201 ou 200 au rejeu
contient `mode`, `organization`, `clientId`, `state: requested` et `revision`
numérique : cette révision est celle de la politique effective lors de la
demande et ne prouve pas l'application de la demande. Une clé réutilisée avec
un autre contenu retourne 409. Le journal de contrôle doit se trouver dans un
répertoire protégé ; il contient le certificat public, jamais la clé privée.

L'opérateur autorisé récupère l'intention par
`GET /internal/v1/enrollments/pending?organization=...&clientId=...` avec le
jeton de commande, la vérifie, puis exécute séparément :

```
kvp-enrollment-approve-lab INTENTION_JSON POLICY_JSON SIGNATURE CLE_PUBLIQUE CLE_PRIVEE_PKCS8 JOURNAL_SIGNATAIRE SECRET_JOURNAL EXPIRATION_UNIX SORTIE_JSON SORTIE_SIGNATURE
```

Tous les chemins, en particulier la clé privée, les sorties et le journal du
signataire, doivent être protégés par les ACL du compte autorisé. Utiliser un
journal et un secret distincts de ceux du moteur. Les sorties sont des fichiers
neufs ; une préparation `SORTIE_JSON.approval.pending` signée permet la reprise
de la même commande après interruption. Un artefact existant différent est
refusé. La résistance aux pertes électriques dépend de la durabilité du système
de fichiers ; elle n'est pas démontrée sous Windows. La clé privée ne transite
pas par l'API Web. L'opérateur publie ensuite les deux fichiers par la procédure
de distribution protégée du laboratoire ; le moteur vérifie la signature et
la période, puis reconstruit le fabric et ses autorisations. Les deux fichiers
ne sont pas une publication atomique : une paire incohérente est refusée.

`POST /internal/v1/enrollments/apply` avec la même intention vérifie que la
révision effective est supérieure à celle demandée et que son binding et ses
ACL sont ceux demandés. Il retourne `applied` seulement dans ce cas ; sinon
409. Cet appel confirme une publication déjà effectuée, il ne publie rien.
Le statut `applied` ne démontre ni connexion QUIC ni connectivité du client.
Ce chemin ne remplace pas la démonstration Web → WPF sur le laboratoire privé.

### Promotion d'un hub administratif vide

La demande d'un premier port exige un hub vide présent dans le journal de
contrôle, un VLAN de 1 à 4094 et une liste d'ACL vide. La demande est durable
et rejouable ; elle ne crée aucun port. L'opérateur vérifie l'intention et le
choix du VLAN avant signature : aucune liste centrale de VLAN approuvés n'est
encore mise en œuvre. Le signataire hors ligne est une autorité distincte et
ne lit pas le journal du serveur : il faut lui transmettre une intention
authentique issue du contrôle et vérifier l'existence du hub. Il refuse la
politique de base expirée ou de signature incorrecte, y compris en reprise.

Après chargement d'une révision signée valide, le fabric associe le hub du
journal et le hub de même identité de la politique ; seuls les bindings et ACL
signés créent des ports et des droits. Le premier port est isolé par défaut.
Le redémarrage reconstruit le même état depuis les deux journaux et la politique
signée. Une suppression administrative du hub avec port est refusée. Une
politique ultérieure qui retire tous les bindings laisse le hub administratif
vide. La suppression est aussi refusée si une intention durable référence le
hub, pour empêcher sa recréation sous le même nom. L'annulation d'intention
n'existe pas encore : cette réserve subsiste même après retrait du binding et
la suppression du hub reste indisponible. La confirmation `applied` reste
distincte de la connexion. Le test `first_port_promotion` utilise un vrai
serveur Rust, le signataire et QUIC sur loopback, avec interruptions de tâches
et reprise ; il ne démontre ni panne électrique, ni l'interface Web ou WPF.
L'API .NET existante exige encore une ACL non vide ; le premier port ne peut
donc pas encore être demandé depuis Web Admin sans adaptation de cette API.

L'utilisateur rapporte un test Windows sur loopback réussi du chemin API Web →
requête moteur → signataire séparé → redémarrage → confirmation `applied`, avec
révision 2 et ports 1/2, ainsi que des refus auditeur, inter-organisation et de
rejeu. Cette observation communiquée n'a pas été revérifiée dans ce worktree.
Elle ne prouve pas l'enrôlement Web de ces ports préexistants, ni la
connectivité native WPF/SCM/NDIS entre QUAL et C2.
