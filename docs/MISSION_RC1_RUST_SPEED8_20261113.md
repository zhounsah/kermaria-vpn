# Mission autonome Codex — RC1 Rust / Speed8 / CNG

Date : 13 novembre 2026. Périmètre LAB_ONLY. Aucune limite artificielle de durée, de commits, de tests ou de développement ; livrer du fonctionnement réel, pas des comptes rendus seuls.

## Base, références et état acquis

- Branche exclusive : codex/rc1-rust-speed8-20261113.
- Worktree : .codex/worktrees/rc1-rust-speed8.
- Base exacte : 6ca79fbe11899e630c1cc9586724211742318f7c.
- Référence Web/WPF : 9b992a59 ; MSI 0.8.4 Speed8 qualifié.
- Référence Rust : docs/SPRINT_11_INTEGRATION_20261113.md ; banc Web -> Control API -> moteur Rust -> politique Ed25519 -> session mTLS opérationnel séparément.
- État RC1 : docs/RC1_INTEGRATION_20261113.md et docs/CONTRAT_INTEGRATION_ADMINISTREE_08.md.

Sur Speed8, le client WPF 0.8.4 a été enrôlé avec un certificat et un profil déjà préprovisionnés ; la console pilote le pair Windows QUIC/mTLS LAB_ONLY. Le moteur Rust n'est PAS le pair de données de ce banc, et sa gestion réelle des organisations/hubs/ports/politiques n'y est pas qualifiée. Le serveur Windows existant détient une clé CNG non exportable, alors que la voie Rust attend une clé privée PKCS#8.

## Objectif P0

Un parcours réel et reproductible sur le banc privé :
Console Web -> organisation/hub/port réels du moteur Rust -> configuration et politique signées réellement appliquées -> enrôlement/profil client -> WPF et service Windows -> véritable tunnel QUIC/mTLS vers le moteur Rust -> ICMP et TCP bidirectionnels -> déconnexion/révocation effective du plan de données.

Ne pas requalifier le banc loopback Rust ou la démonstration Speed8 Windows isolée comme si la chaîne complète avait déjà été prouvée.

## Travail demandé

1. Identifier les interfaces actuelles de clés TLS du serveur Rust, la frontière PKCS#8 et l'identité CNG du pair Windows sans jamais exporter la clé privée.
2. Choisir et implémenter un chemin maintenable et protégé : fournisseur de signature CNG Windows compatible avec la bibliothèque TLS/QUIC utilisée, OU un provisionnement explicite d'une identité serveur Rust distincte, approuvée par la PKI LAB existante et correctement protégée. Ne pas fabriquer de cryptographie ni de nouvelle autorité pour contourner la difficulté. Documenter le choix et sa preuve, y compris la sauvegarde/rotation si nécessaire.
3. Lier la configuration effective signée du moteur Rust aux opérations réelles de l'API et de la console Web : organisation, hub, port, ACL, MAC, profils, revisions, admission et répartition des sessions. Une simple création administrative ou un état simulé ne suffit pas.
4. Faire communiquer le client Windows existant (WPF/services/Always On quand applicable) avec ce serveur Rust, avec mTLS, CRL, identité et révocation intactes. Conserver les protections d'enrôlement et le refus des mauvais UUID/organisations/protocoles.
5. Prouver au niveau du moteur Rust l'usage et la révocation des droits de données : interdire effectivement le TX/RX après retrait du droit ; ne pas se contenter de couper le canal WSS d'administration.
6. Vérifier le cycle de vie complet : redémarrage du serveur, perte réseau, session QUIC fermée, IP/routes/MTU côté Windows, reprise autorisée, refus des permissions insuffisantes, journaux sans secrets.
7. Préparer les travaux nécessaires au provisionnement initial d'une machine vierge (certificat et profil d'accès) mais les présenter séparément tant que le parcours n'a pas été qualifié. Pas de nouvelles identités manuelles non documentées.
8. Exécuter builds Rust/.NET/Web, tests de contrats, essais natifs sur deux processus/VM avec captures/compteurs, puis produire les empreintes exactes. Préserver le MSI Speed8 0.8.4 comme référence, et ne pas revendiquer un nouveau MSI intégré avant preuve.

## Ressources et coordination

Banc isolé Speed8 uniquement sur KERMARIA-SRV-01.home.bzh :
- KVP-MANAGED-CTRL-LAB (contrôleur existant)
- KVP-SPEED8-CLIENT-20261110 (client existant)

Contrôler les VM par UUID et l'attache au vSwitch privé avant toute mutation. Les modifications ne doivent toucher que les services et identités propres à ce labo, avec sauvegarde du fichier de configuration antérieur et retour arrière vérifiable.

Ne pas toucher aux trois VM NDIS080 : elles sont réservées à l'autre agent sur le défaut PnP. Ne pas modifier le pilote NDIS, les sources KVD2 ni les worktrees des autres agents.

Ne pas modifier SRV-24/25, CultureVap, HOME.BZH de production, VLAN, GPO, Freebox, AD CS de production ni les clés privées. La PKI de laboratoire existante et le dossier central d'identifiants doivent être réutilisés lorsque compatibles. Aucune manipulation d'une clé CNG non exportable visant à l'extraire. Respecter tout refus explicite d'exécution et sécuriser les régressions.

## Critère PASS

Une même configuration réellement appliquée et signée fait apparaître un hub/port et une session authentifiée sur le serveur Rust ; depuis le client WPF Windows, le trafic IP bidirectionnel passe sur le même transport QUIC/mTLS Rust ; les droits inter-organisations et les révocations arrêtent le plan de données ; le retour arrière et les nettoyages Windows sont démontrés. Le certificat serveur est géré avec une méthode compatible, protégée et reproductible.

Les preuves loopback existantes ne suffisent pas. Renvoyer PARTIAL si l'un de ces maillons reste non qualifié.

## Livrables

Commits isolés, rapport docs/RC1_RUST_SPEED8_RESULTATS_20261113.md, preuves, manifestes source/binaire SHA-256, commandes natives réellement exécutées, procédure de démonstration et instructions de convergence vers integration/v08-rc1-20261113. Aucun merge vers main et aucune modification directe de la branche d'intégration.

Continuer à coder, corriger et tester les sous-objectifs indépendants accessibles. Réduire les audits répétitifs et ne déclarer que les fonctionnalités observées.