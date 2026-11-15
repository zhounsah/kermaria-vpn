# Kermaria VPN — Dossier de démarrage Codex V1.2

> **Priorité active du 14 novembre 2026 : SSL-VPN / TLS 1.3 sur TCP 443.** La [décision active](docs/REORIENTATION_SSL_TLS_20261114.md) remplace les priorités de développement QUIC historiques qui suivent. Le code QUIC est conservé sans développement actif. Les phases 11/12 exigent des preuves natives spécifiques TLS/TCP et restent ouvertes.

Date de référence : 31 octobre 2026. Statut : **spécification de produit et lot de démarrage**, pas un logiciel déjà opérationnel.

## Vision produit
Créer un véritable logiciel VPN autonome, serveur + client + pilote Ethernet virtuel + interface d'administration, inspiré de la simplicité d'usage de Zscaler Client Connector et des capacités réseau de SoftEther VPN, sans copier leurs marques ou leur code.

Les choix validés :
- **L2 par défaut**, véritables hubs Ethernet virtuels, ponts contrôlés vers les VLAN physiques ; **L3 natif** également.
- Plusieurs cartes réseau virtuelles, visibles dans Windows, créées à la demande après installation d'un pilote signé.
- Client Windows 11 avec service système, interface utilisateur et interface admin selon permissions.
- Console Web centralisée prioritaire + gestion locale avec mêmes règles d'autorisation.
- SRV-24 et SRV-25 sous Windows Server 2025, **cohabitation avec SoftEther pendant migration**.
- Haute disponibilité : basculement automatique ; **changement d'IP client acceptable**, pas de garantie de conservation des sessions TCP.
- Transport propriétaire avec chiffrement éprouvé et protocole standard (IKEv2 prioritaire) avant retrait définitif de SoftEther.
- Fonctions supplémentaires : Always On, reconnaissance du LAN, journalisation/diagnostic, Tailscale en secours, actions distantes avec contrôle fort.

## Deux impératifs
1. **NE PAS modifier ni interrompre la production** : SRV-24, SRV-25, UCG-Fiber, Hyper-V, les ports publics et les hubs SoftEther restent intacts tant qu'un plan de changement n'a pas été explicitement approuvé.
2. **NE PAS confondre prototype et production** : pilote Windows, cryptographie, IKEv2, commutation L2 et HA sont des chantiers distincts, testés avant mise en service.

## Sommaire
- `PROMPT_CODEX.md` : prompt initial à remettre à Codex.
- `AGENTS.md` : règles pour tous les agents Codex.
- `docs/SPECIFICATIONS.md` : besoins fonctionnels, périmètre, critères.
- `docs/ARCHITECTURE.md` : modules, interfaces, états.
- `docs/ADAPTERS_WINDOWS.md` : pilote / cartes virtuelles / faisabilité Windows.
- `docs/RESEAU_L2_L3.md` : hubs, ponts VLAN, isolation et routage.
- `docs/HA_ET_MIGRATION.md` : SRV-24/25, SoftEther, failover, NAT et rollback.
- `docs/SECURITE.md` : modèle de menace et garde-fous.
- `docs/API_ET_INTERFACE.md` : console web, mode local, rôles.
- `docs/TESTS_ET_RECETTE.md` : validation par composants et intégration.
- `docs/REFERENCES.md` : documentation officielle et points à confirmer.
- `backlog/LOTS_CODEX.md` : lots de travail, dépendances et livrables.
- `backlog/ISSUES.json` : tickets préformatés et critères de réussite.
- `assets/maquette_kermaria_vpn_*.png` : références visuelles validées, non équivalentes à des captures d'une application fonctionnelle.

## Démarrage recommandé
Copier ce dossier à la racine d'un nouveau dépôt de code. Donner `PROMPT_CODEX.md` comme instruction initiale à Codex, avec `AGENTS.md` présent dans le dépôt. Commencer par les lots A à C en laboratoire **sans aucun accès en écriture à HOME.BZH**. Livrer du code compilable/testable, pas seulement des wireframes.

## Ce qui reste inconnu
Configuration réelle des bridges SoftEther, ports déjà occupés, connectivité des vNIC, compatibilité finale du modèle de pilote avec Windows Server 2025, capacité de CPU/RAM, routage NAT existant et besoin réel en simultanéité. Ne jamais inventer ces valeurs. Ajouter des sondes en lecture seule et expliciter les hypothèses.
