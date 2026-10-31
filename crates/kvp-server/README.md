# Service de commutation — LAB_ONLY

Ce service est un prototype de plan de données. Par défaut il n'accepte que la boucle locale ; le mode `*_isolated_lab` ouvre explicitement une adresse `198.18.0.0/15` avec liste exacte des pairs dans un namespace ou des VM sans interface physique. Il vérifie les certificats TLS de chaque client et recherche dans une politique signée le triplet exact certificat, organisation et hub. Cette politique attribue aussi un seul port, un VLAN virtuel et une MAC source autorisée. Le client ne peut pas choisir son port. Les règles de remise sont directionnelles et refusées par défaut ; un hub appartient à une organisation. Le serveur commute en mémoire, sans bridge physique ni pile IP.

## Démarrage

```text
kvp-server-lab ADRESSE CERT_SERVEUR_DER CLE_PKCS8_DER CA_CLIENT_DER POLITIQUE_JSON SIGNATURE_ED25519 CLE_PUBLIQUE_ED25519
```

`ADRESSE` doit désigner la boucle locale sauf si `KVPN_LAB_ALLOWED_PEERS` est défini avec une liste d'IP exactes `198.18.0.0/15` dans un laboratoire isolé ; l'adresse d'écoute doit alors aussi appartenir à cette plage. Certificat serveur et CA client sont au format DER ; la clé serveur est PKCS#8 DER. Les fichiers de politique sont les octets JSON exacts, une signature Ed25519 détachée brute de 64 octets et une clé publique brute de 32 octets. La clé publique et les fichiers de certificats doivent être sélectionnés et protégés par l'opérateur ; aucune identité ou clé n'est intégrée au binaire. `lab/linux/generer-identites-lab.py` fournit uniquement des identités **éphémères de laboratoire** ; le test `service_process.rs` en génère également.

La politique `Policy` version 1 est définie dans `src/lib.rs` : `lab_only: true`, `max_sessions`, `queue_capacity`, `bindings` et `rules`. Chaque binding contient le certificat public client DER sous forme de tableau JSON d'octets, `organization_id`, `hub_id`, `port_id`, `vlan_id` et `source_mac`. Chaque règle indique les deux ports autorisés à communiquer dans un même couple organisation/hub. Tout champ inconnu, signature invalide, port en doublon, MAC en doublon par VLAN/hub ou règle vers un port absent provoque le refus au démarrage. Il n'y a aucune règle d'autorisation implicite.

Un client de laboratoire doit effectuer le handshake de `kvp-transport-quic`, puis attendre `Session::await_admission()` avant d'annoncer une session active : le serveur n'admet la session qu'après avoir réservé le port et vérifié les quotas. `kvp-probe-lab` est un outil de test piloté sur stdin (`SEND HEX`, `RECV`, `CLOSE`) ; ses entrées/sorties sont des trames en mémoire et il ne configure aucune interface réseau.

## Bornes et événements

La politique limite les sessions globales à 256 au maximum, la file de chaque session à 128 trames, les bindings à 256 et les règles à 4096. Le switch applique également les limites de ports, FDB et débit configurées par défaut. Une deuxième session sur le même port est refusée. Une file pleine provoque l'abandon de la trame et un événement, sans file infinie. La déconnexion retire la session et purge les MAC de son port, en conservant le port et ses ACL pour une reconnexion. Les événements JSON sur stderr indiquent ouvertures, refus, déconnexions, purge FDB et saturation, sans contenu de trame ni certificat.

Le flux fiable permet émission et réception simultanées via deux moitiés indépendantes. L'attente du premier octet d'une nouvelle trame n'impose pas le délai de cinq secondes ; une trame commencée doit terminer son cadrage dans ce délai. Un keepalive QUIC de cinq secondes maintient la session inactive ; un test la laisse inactive 35 secondes avant un nouvel échange. Aucun mécanisme de reconnexion automatique n'est implémenté.

## Tests et limites

`cargo test -p kvp-server -p kvp-switch -p kvp-transport-quic` exécute notamment un serveur et deux clients dans trois processus distincts sur loopback : échange bidirectionnel de trames de type ARP simulées, politique signée altérée, identité d'une autre organisation, usurpation de MAC, quota, déconnexion et reconnexion, purge ciblée de FDB et inactivité de 35 secondes. Le test Rust seul ne démontre pas un ping OS. Le [laboratoire à deux VM Linux](../../lab/evidence/phase3-qemu-two-vms/README.md) apporte séparément cette preuve avec TAP, ARP, ping et captures.

Le service n'est pas utilisable en production : le mode non-loopback exige une configuration LAB_ONLY explicite mais ne prouve pas à lui seul l'isolation du système ; aucun renouvellement ni révocation des certificats, expiration ou anti-rejeu durable de l'ancienne politique signée, stockage sécurisé des clés, API de gestion complète, défense anti-DoS globale ni pilote Windows. La négociation est traitée séquentiellement et peut bloquer jusqu'au timeout pour une connexion incomplète. Les sessions et compteurs sont volatils. Un endpoint de statut HTTP optionnel, avec jeton dédié, n'écoute que sur `127.0.0.1`, est limité à une organisation configurée et n'offre aucune mutation du moteur.
