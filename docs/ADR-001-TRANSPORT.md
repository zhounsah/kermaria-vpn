# ADR-001 — Moteur Rust et transport QUIC/TLS 1.3

**Date : 31 octobre 2026 — statut : accepté pour le prototype `LAB_ONLY`, décision de production différée.**

État historique de phase 2 : `kvp-server` reliait deux clients QUIC au switch mémoire sur loopback, selon une politique signée, sans liaison à une carte OS. Les réserves sur le flux fiable, les pertes et le MTU sont détaillées dans [ADR-006](ADR-006-QUIC-FLUX-DATAGRAMMES.md).

Mise à jour phase 3 : un `TapProvider` Linux et le mode réseau d'essai explicite ont permis une [preuve à deux VM](../lab/evidence/phase3-qemu-two-vms/README.md) avec ARP et ping IPv4 issus des noyaux invités. Le mode loopback demeure la valeur par défaut ; aucun résultat de cette campagne ne qualifie Windows ou un WAN.

## Contexte et décision

Le moteur L2, ses contrats et la logique de session sont implémentés en Rust. Le transport natif expérimental utilise Quinn pour QUIC et rustls pour TLS 1.3. Le produit définit uniquement son enveloppe de session et de trames ; il ne réimplémente aucune primitive cryptographique. Les ports de commutation restent des objets mémoire : aucun pilote ni bridge physique ne dépend du transport.

La version de laboratoire actuelle est `KVP2`, ALPN `kermaria-lab/2`. Le client demande une organisation et un hub ; le serveur exige un certificat client validé par son autorité puis compare exactement le certificat feuille et le couple `(organization_id, hub_id)` à une association autorisée en mémoire. Le client vérifie la chaîne et le nom du certificat serveur. Toute version ou ALPN incompatible est refusée. TLS 0-RTT est désactivé. L'écoute et la connexion sont bornées à la boucle locale.

## Format et limites actuels

La négociation commence par magic, version et identifiants bornés. Après acceptation, chaque trame est préfixée par une longueur non signée sur 16 bits en ordre réseau, puis envoyée sur **un flux QUIC bidirectionnel fiable et ordonné**. Cette option simplifie la preuve d'authentification, de cadrage et de livraison entre deux processus. Les trames de 14 à 1522 octets sont acceptées par le transport ; le switch impose ensuite sa politique Ethernet stricte. Délais de cinq secondes et fermeture sur erreur de cadrage limitent l'état bloqué.

Le flux ordonné peut introduire un blocage de tête de ligne pour des trames Ethernet indépendantes. QUIC DATAGRAM, la fragmentation/réassemblage bornés, le budget MTU, la gestion des pertes et le contrôle de débit applicatif sont **non développés**. La version 2 n'est pas un protocole publié stable et v1 n'est pas accepté. Aucun endpoint réseau externe ne doit être ouvert avec ce code.

## Conditions avant exposition réseau réelle

- Établir une PKI et un provisionnement d'identité utilisateur/appareil par organisation, avec révocation, rotation, expiration et stockage sûr des clés ; retirer la liste d'autorisations en mémoire au profit d'une politique signée validée côté serveur.
- Associer sans ambiguïté la session autorisée à un port du hub dans l'orchestrateur, vérifier ACL et quotas avant toute injection et conserver un audit structuré sans secrets.
- Définir les enveloppes de données, MTU, fragmentation, anti-DoS UDP, timeouts, heartbeat/reconnexion et comportements de perte ; tests de dégradation, charge et fuzzing du protocole.
- Mesurer latence et débit avec flux et datagrammes sous pertes avant de retenir un mode de transport de production. La compatibilité avec pare-feu/NAT et le basculement HA doivent être évalués séparément.
- Faire relire indépendamment l'implémentation et les choix de bibliothèque, conserver un inventaire de licences et des correctifs de sécurité.

Le transport QUIC natif et IKEv2/IPsec standard sont deux accès distincts. La présence de QUIC ne satisfait pas l'exigence d'un serveur IKEv2 interopérable.
