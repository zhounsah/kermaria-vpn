# Laboratoire Ethernet TAP Linux — LAB_ONLY

Deux niveaux de preuve sont disponibles, tous deux **sans liaison à une interface physique** :

1. `lancer-labo.sh` exécute un serveur et deux clients dans trois namespaces réseau d'une seule distribution WSL. Les [preuves des sources finales](../evidence/phase3-final-code-namespaces-2026-10-31/summary.json) montrent ARP et ping des piles Linux, mais **un seul noyau**.
2. Le laboratoire [deux VM QEMU](LABO_DEUX_VM.md) démarre deux noyaux Alpine distincts, chacun avec un TAP Kermaria, et un serveur dans un namespace hôte isolé. Les [preuves enregistrées](../evidence/phase3-qemu-two-vms/README.md) confirment ARP, ping IPv4 bidirectionnel et trafic QUIC ; c'est la preuve inter-systèmes de cette phase.

Le `TapProvider` crée exclusivement une interface `kvplab...` après l'admission QUIC mTLS. Il ne configure ni adresse ni route. Les scripts et commandes de laboratoire affectent explicitement les adresses réservées aux essais, les MAC et les ACL ; aucun client ne choisit un autre hub ou une autre organisation sans que le serveur vérifie sa politique signée. Le mode réseau `198.18.0.0/15` est une ouverture **explicite** et n'est pas le comportement par défaut, qui demeure loopback.

Le pilote NDIS Windows est un chantier séparé : cette réussite Linux ne prouve ni la présence de cartes Windows ni leur signature ou leur compatibilité.

## Régression L2 et L3 dans trois namespaces

`executer-labo-isole.py` accepte `--routed` pour une campagne L3 IPv4 avec deux sous-réseaux de documentation, une politique Ed25519 routée et des routes configurées **uniquement dans les namespaces éphémères**. Sans cette option, il vérifie le L2 natif habituel. Les deux variantes exigent des binaires Linux statiques, une fixture créée sous `/tmp` par `generer-identites-lab.py` (avec `--routed` pour le L3), root et `/dev/net/tun`. Elles enregistrent ping, voisins ARP, PCAP TAP/QUIC, refus inter-organisation et nettoyage. Le L3 vérifie aussi le TTL 63 dans les captures après passage du routeur.

Cette campagne utilise un seul noyau WSL et ne remplace pas les deux VM indépendantes ni une validation Windows. Les certificats et clés éphémères de la fixture ne doivent pas être copiés dans le dépôt ; supprimer la fixture ciblée après extraction des seules preuves. Voir la [validation phase 8](../evidence/phase8-integrated/README.md) pour les commandes exécutées et leurs limites.
