# ADR-012 — Client Windows, service et IPC

**Statut : décision de prototype ; service et IPC privilégié non implémentés.**

## Interface

Conserver WPF pour le prototype existant : compilation et composants Windows déjà disponibles, navigation et tests existants. WinUI 3 reste une cible possible du backlog G03, avec intégration Windows App SDK et coût de distribution et migration à qualifier. Aucune équivalence visuelle ou d’accessibilité n’est supposée ; décider après essai des parcours, de l’accessibilité et du packaging sur les versions Windows cibles. Aucune migration n’est nécessaire pour valider les modèles de profils.

## Séparation prévue

Le service futur sera distinct de l’interface et contrôlé par le SCM, avec cycle de vie, arrêt borné, reprise, journaux durables et compte de service à privilèges minimaux. Aucun service n’est actuellement installé ou codé. Les profils utilisateur et machine devront être stockés séparément avec ACL explicites ; les profils machine ne seront modifiables que par une autorité vérifiée côté service. Le profil utilisateur actuel ne contient aucun secret et ne constitue pas une politique machine.

Le pipe de laboratoire `CurrentUserOnly` ne convient pas à un service multi-utilisateur : il ne prouve pas l’identité de l’application ni celle du serveur face à un processus du même compte. Avant toute commande privilégiée, définir et tester identité du serveur et du client, ACL de pipe limitant les SID autorisés, refus des accès distants, contrôle serveur du jeton et des privilèges sans conserver une identité usurpable, protocole versionné borné et délais. Chaque opération sensible exigera autorisation explicite, identifiant d’opération, anti-rejeu et idempotence durables, audit protégé sans secrets et gestion des pannes. La confidentialité et l’intégrité du canal, la résistance à l’usurpation et au déni de service doivent faire l’objet d’une conception et de tests indépendants ; un défi aléatoire seul ne réalise pas ces propriétés. Aucune commande sensible ne doit être ajoutée au pipe actuel.

## Connexion et reprise

Les noms principal et secondaire et l’option de connexion automatique sont enregistrés localement comme préférences inactives. Avant activation : liste de serveurs authentifiée, certificats et révocation, politique machine, choix et renouvellement de l’identité, ordre de priorité, jitter, limites de tentatives, distinction hors ligne / identité refusée / indisponibilité, et tests de basculement et de retour. Une connexion n’est affichée qu’après confirmation du moteur et de l’interface opérationnelle ; disponibilité réseau ou réponse DNS ne suffisent pas. Aucun changement d’adaptateur, route ou DNS n’est permis avant moteur Windows qualifié et tests sur VM de laboratoire. Les réseaux de production restent hors périmètre.

L’autorisation finale des opérations futures doit être vérifiée par le moteur côté serveur, indépendamment des contrôles de l’interface locale et avec la même politique que la console Web. Le laboratoire actuel distingue `admin` (observation, création/suppression autorisées par les règles existantes) et `auditor` (observation) ; aucun de ces rôles ne confère aujourd’hui de privilège au client local. Leur généralisation produit et leur correspondance d’identités restent à concevoir et tester.
