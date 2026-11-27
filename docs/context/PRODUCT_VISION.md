# Vision produit — Kermaria VPN

Version initiale de contexte : 27 novembre 2026. À relire avec le propriétaire du projet.

## Pourquoi ce logiciel existe
Remplacer progressivement SoftEther VPN dans un environnement Windows/AD réel. Le produit doit être utilisable au quotidien par un administrateur réseau, avec une interface Web principale en français et anglais, et un client simple. Le moteur et le protocole VPN restent ceux de Kermaria, même si les pilotes proviennent de projets tiers.

Le produit doit permettre d'installer un serveur, créer un hub, créer un utilisateur local, choisir ses droits, configurer un pont si nécessaire et établir une connexion réelle sans devoir consulter les politiques signées. Le fonctionnement sécurisé doit être intégré, pas transféré à l'opérateur.

## Ergonomie
- SoftEther VPN Server Manager : référence des objets métier, workflows et densité raisonnable de l'administration ; ne pas en copier aveuglément l'implémentation ou l'apparence.
- Serveur : vue d'ensemble, hubs, écouteurs, protocoles, ponts, routage, site-à-site, HA, certificats serveur, journaux, mises à jour, paramètres.
- Hub : utilisateurs, groupes, Auth Type, sessions, ACL, VLAN, tables MAC/IP, paramètres de sécurité, statistiques. Organiser les menus selon ces tâches et éviter les doublons.
- Avancé : audit, politiques signées, autorités internes, empreintes, checkpoints, état détaillé et diagnostics. Pas d'étape avancée obligatoire pour les tâches courantes.
- Un formulaire affiche uniquement les champs nécessaires à la méthode sélectionnée. Un utilisateur Password se crée avec son nom et son mot de passe. Un certificat client est requis seulement pour les types ou stratégies qui le demandent.
- Indiquer Appliqué / En attente / Erreur / Désactivé / Non configuré en distinguant le souhait enregistré de l'état du moteur. Les détails techniques restent consultables.

## Principes d'arbitrage
La simplicité ne doit pas affaiblir les droits ni le chiffrement. Les fonctionnalités facultatives restent facultatives. Un mécanisme complexe ne mérite d'être conservé que si ses garanties justifient sa présence ; proposer une migration sûre si une simplification interne est pertinente. Aucun changement de sécurité majeur silencieux.
