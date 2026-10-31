# Laboratoire Ethernet TAP Linux — LAB_ONLY

Deux niveaux de preuve sont disponibles, tous deux **sans liaison à une interface physique** :

1. `lancer-labo.sh` exécute un serveur et deux clients dans trois namespaces réseau d'une seule distribution WSL. Les [preuves des sources finales](../evidence/phase3-final-code-namespaces-2026-10-31/summary.json) montrent ARP et ping des piles Linux, mais **un seul noyau**.
2. Le laboratoire [deux VM QEMU](LABO_DEUX_VM.md) démarre deux noyaux Alpine distincts, chacun avec un TAP Kermaria, et un serveur dans un namespace hôte isolé. Les [preuves enregistrées](../evidence/phase3-qemu-two-vms/README.md) confirment ARP, ping IPv4 bidirectionnel et trafic QUIC ; c'est la preuve inter-systèmes de cette phase.

Le `TapProvider` crée exclusivement une interface `kvplab...` après l'admission QUIC mTLS. Il ne configure ni adresse ni route. Les scripts et commandes de laboratoire affectent explicitement les adresses réservées aux essais, les MAC et les ACL ; aucun client ne choisit un autre hub ou une autre organisation sans que le serveur vérifie sa politique signée. Le mode réseau `198.18.0.0/15` est une ouverture **explicite** et n'est pas le comportement par défaut, qui demeure loopback.

Le pilote NDIS Windows est un chantier séparé : cette réussite Linux ne prouve ni la présence de cartes Windows ni leur signature ou leur compatibilité.
