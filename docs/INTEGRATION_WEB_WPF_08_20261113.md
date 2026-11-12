# Intégration Web / WPF 0.8 — mission du 13 novembre 2026

Branche `codex/v08-web-wpf-integration-20261113`, worktree `.codex/worktrees/v08-web-wpf-integration`.

## Sources et périmètre

Base exacte `beba93cfa1fef39e4ec31b88f757c6a93c84bc1f` de `codex/managed-adapters-20261111`. Son ancêtre `3fb95089c798b98d986ce50a8b0dd8f249ae26ad` est le HEAD observé de `feat/client-protocols-20261110` : les composants committés WPF et protocoles sont déjà inclus. Aucun cherry-pick global des modifications locales des références.

Reprise sélective de deux corrections Web locales de managed-adapters : import explicite `listenerApi.ts` et `--experimental-transform-types` dans la commande de tests Node 24. Les autres modifications locales de managed-adapters, v0.7, claude-v08 et main sont préservées. Aucun fichier de pilote NDIS, de moteur standard ou du banc NDIS080 modifié.

Le rapport Speed8 du 12 novembre prouve un pair Windows LAB_ONLY KVP3 et non le serveur Rust complet. Son autorisation signée a expiré. Toute nouvelle recette doit avoir des preuves et des empreintes propres.

## Contrat consommé et correction

Le catalogue `shared/Kermaria.ServiceProtocol/VpnProtocols.cs` reste propriétaire des identifiants et statuts des protocoles. WPF valide le catalogue contre cette définition au lieu de l'ancien statut codé en dur `native_lab`.

Quand `managed-adapters.json` configure la gestion centrale, les opérations IPC existantes `ClientInfo`, `ListProfiles`, `Connect`, `Disconnect` et `Status` utilisent le gestionnaire natif administré. `Connect.ProfileId` désigne alors le UUID du profil attribué par la console ; il ne désigne pas librement un profil d'accès. Révision appliquée égale à la révision désirée, absence d'ordre central en attente, permission `use_vpn`, appartenance au poste et protocole Kermaria sont vérifiés côté service. Les profils d'autres organisations et non attribués ne sont pas proposés. Une gestion centrale indisponible échoue fermée.

Les sessions Wintun existantes fournissent les états et le transport observé. WPF utilise l'inventaire service pour les adresses actives. Le superviseur conserve l'impersonation du demandeur et les challenges IPC. Les délais des commandes de connexion sont harmonisés avec le délai natif de 30 secondes et le nettoyage.

Les intentions locales de reconnexion sont en mémoire, annulées par déconnexion locale, déconnexion Web ou changement de révision centrale. Les erreurs d'autorisation ne sont pas retentées. Le démarrage après reboot est piloté par `always_on_profile_id` central persistant. WPF ne remplace pas une connexion Always On imposée : il utilise le workflow de dérogation existant.

La console relit les postes toutes les cinq secondes. Une observation de session exige le canal en ligne, la révision actuelle et les horodatages de réception ET de mesure âgés de moins de 75 secondes. Une ancienne connexion persistée ne devient pas une connexion actuelle.

## Coordination multiprotocole

Aucune nouvelle définition de catalogue ni modification du schéma partagé. La branche consomme le catalogue existant. Le nouveau raccordement des profils centraux concerne le fournisseur administré L3 Kermaria ; les profils natifs existants continuent leur chemin en l'absence de gestion centrale. L'attribution centrale des protocoles standards demande un contrat propriétaire explicite associant le UUID MachineProfile au protocole autorisé et à son fournisseur natif. Ne pas déduire ce protocole du nom affiché ou inventer un second catalogue.

## Recette à effectuer et critères

1. Builds et contrats locaux : agent, WPF, superviseur, Control API et Web ; tests permissions, isolation, révisions, catalogues, fraîcheur.
2. Speed8 : relever l'état natif, préserver configurations et services, renouveler uniquement les documents LAB_ONLY avec la clé existante sans exporter de clé, déployer un commit exact.
3. Console réelle : sélectionner le poste authentifié, publier/appliquer un profil puis constater la révision côté client.
4. WPF : connexion par le superviseur réel, TCP et ICMP bidirectionnels, déconnexion et retrait des adresses/routes, coupure et reconnexion.
5. Redémarrage du client : profils persistants et application Always On uniquement si explicitement configurée par l'administrateur.
6. Installation : MSI reproductible sur sources exactes, gestion des services et WPF, désinstallation bornée. Aucune revendication de distribution publique du NDIS.

Statut initial : EN COURS. Les tests de contrats ne sont pas des preuves de trafic natif. Les résultats seront inscrits séparément dans ce document et `ETAT_IMPLEMENTATION.md`.
