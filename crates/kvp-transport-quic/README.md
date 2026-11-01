# Transport QUIC — LAB_ONLY

Prototype limité à la boucle locale par défaut ; des fonctions `*_isolated_lab`
acceptent explicitement `198.18.0.0/15` et une liste exacte des pairs dans un
laboratoire sans NIC physique. Quinn et rustls
assurent QUIC et TLS 1.3 ; chaque côté valide la chaîne du certificat de son
pair, et le client vérifie le nom du serveur. Le serveur compare le certificat
client validé à une liste explicite d'associations certificat/organisation/hub ;
aucune association n'est autorisée implicitement. ALPN `kermaria-lab/2`, entête
`KVP2`, version 2 et TLS 0-RTT désactivé. Les identifiants d'organisation et de
hub demandés par le client sont vérifiés ensemble côté serveur avant que la
session soit exposée à l'appelant. La version 1 est incompatible et refusée.

Le serveur de politique dispose aussi de `kermaria-lab/3` et du cadrage KVP3 décrit dans [son contrat](../kvp-server/README.md). Le transport n'émet pas de succès V3 lui-même : le serveur doit d'abord vérifier le binding signé et réserver le port. Les endpoints de transport génériques restent V2 ; ils ne constituent pas un serveur de politique V3.

Une session utilise un flux QUIC bidirectionnel fiable et ordonné : un entier
16 bits en ordre réseau précède chaque trame Ethernet de 14 à 1522 octets sans
FCS. Aucun accès direct à une interface réseau ou bridge n'est prévu. Les délais
d'écriture et de lecture d'une trame déjà commencée valent cinq secondes ; l'attente du premier octet d'une nouvelle trame n'utilise pas ce délai. Un keepalive QUIC de cinq secondes évite la fermeture d'une session autrement inactive. Une erreur de cadrage ou un délai
ferme la connexion pour éviter toute désynchronisation du flux. La limite de
14 octets valide uniquement l'entête Ethernet ; le switch applique sa propre
politique de taille. QUIC assure le transport, mais ce prototype ne fournit ni
QUIC DATAGRAM ni fragmentation/réassemblage applicatifs.

`cargo test -p kvp-transport-quic` crée des certificats éphémères en test et
vérifie les échanges bidirectionnels, les refus de certificats, de hub et d'accès
à une autre organisation, ainsi qu'une liaison entre deux processus
`kvp-quic-lab` via loopback. Le binaire accepte
des certificats DER et clés PKCS#8 fournis par l'appelant ; ses deux rôles
échangent exclusivement deux trames prédéfinies de démonstration. Les fichiers
temporaires des tests ne servent jamais d'identité persistante.

Le code ne constitue pas un service VPN utilisable : absence de gestion de
certificats, révocation, rotation, identité utilisateur/appareil distincte,
politiques signées, anti-DoS global, heartbeat/reconnexion, métriques, service
associant transport et switch, audit, tests de charge et validation de sécurité
indépendante. Un test d'intégration relie le transport au switch en mémoire. La
liste d'associations est fournie en mémoire par l'appelant. Le service de laboratoire
`kvp-server` la construit à partir d'une politique signée, mais la gestion de ses
clés, son expiration et l'anti-rejeu restent à développer. Ne pas ouvrir ce prototype à
un réseau non isolé ni l'utiliser avec des identités de production. Le
[laboratoire à deux VM](../../lab/evidence/phase3-qemu-two-vms/README.md)
constitue une preuve Linux distincte des tests du protocole seul.
