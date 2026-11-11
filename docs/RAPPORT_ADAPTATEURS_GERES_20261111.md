# Rapport d’avancement — Adaptateurs gérés Kermaria VPN

Relevé du 11 novembre 2026. Référence de développement observée `4c01fced`, branche `codex/managed-adapters-20261111`.

Le lot est avancé en code, compilé et vérifié par un scénario logiciel ciblé. La livraison fonctionnelle complète reste à qualifier sous Windows avec les adaptateurs, le service, le relais et le pilote signé.

## Emplacement des travaux

Le plan demandé se trouve dans le dépôt principal, sous `docs/PLAN_ADAPTATEURS_GERES.md`. Sa version dans ce checkout conserve le cadrage initial du 10 novembre.

Les développements et leur suivi détaillé sont dans `.codex/worktrees/managed-adapters`, sous le dossier du projet. La branche V0.7 et ses modifications ont été conservées dans `.codex/worktrees/v0.7`.

Le code SoftEther fourni a servi de référence pour la séparation entre inventaire des cartes, profils et affectations.

## État par lot

| Lot | Travail réalisé | Validation disponible | Travail restant |
|---|---|---|---|
| AG00 | Identification du client installé et de la base V0.7 ; déplacement du chantier dans le projet | Commits et chemins vérifiés | Vérifier à nouveau les versions avant déploiement |
| AG01 | Contrats versionnés pour cartes, profils, enrôlement, configuration, observations, ordres et dérogations | Compilation et scénario local | Compatibilité à confirmer avec les installations réelles |
| AG02 | Enrôlement distinct des adaptateurs, canal WSS sortant, commandes typées, contrôle des rôles et audit | Échanges WebSocket sur boucle locale | Handshake mTLS et révocation sur un service déployé |
| AG03 | Journal durable, idempotence, reprise des ordres et suivi des ressources après échec partiel | Réouverture du journal et rapprochement ciblé vérifiés | Crash et reprise réels sous Windows |
| AG04 | Fournisseur Wintun ; raccordement des miniports L2 ; création, renommage et retrait en source | Build .NET ; WDK Release x64, InfVerif et Inf2Cat réussis | Signature, installation et cycle PnP natif |
| AG05 | Affectations, exclusivité par carte, conflits réseau, routes/DNS signés, Always On et choix de trafic IPv4 | Scénario logiciel de compatibilité et de filtrage | Pré-logon, coexistence, DHCP, NAT et retrait effectifs |
| AG06 | Mot de passe du parc, secours à usage unique, suspension, profil temporaire, autre carte, routes/DNS et mode temporaire | Vérificateurs, permissions, expiration et priorité centrale vérifiés localement | Parcours hors ligne et restauration natifs ; changement d’adresse lié à une admission autorisée |
| AG07 | Fenêtre WPF, choix de carte par profil et console Web des postes | Builds WPF et Web réussis | Vérification visuelle et parcours complet avec le service |
| AG08 | Recette courte et récupération documentées | Procédure disponible | Exécution native et décision de livraison |

## Comportements implémentés

Le service distingue la configuration demandée, la dernière configuration appliquée et l’état observé. Un ordre reçu ou mis en attente ne suffit pas à annoncer une application réussie.

Les affectations locales exigent la délégation centrale. Si une session est active, la confirmation « Déconnecter puis appliquer » vise son identifiant exact. Les choix sont conservés dans le journal et remontent à la console.

Une dérogation peut suspendre la connexion ou lancer temporairement un profil provisionné. Le choix d’une autre carte, des routes/DNS ou d’un autre mode exige les droits correspondants. Une nouvelle révision centrale annule la dérogation ; un doublon conserve son échéance. Le code de secours est consommé durablement avant l’effet demandé.

Le mode Tout Internet cible actuellement IPv4. Il exige une autorisation signée du relais et l’autorisation du pair de passerelle. Les espaces privés restent soumis aux droits réseau explicites.

Les cartes impliquées dans une application échouée restent identifiées après réouverture du journal. Un ordre suivant peut les réconcilier ou demander leur retrait.

## Limites techniques à lever

- La variante du pilote pour le service Tunnel a compilé sous WDK en Release x64. InfVerif et Inf2Cat ont réussi. Le catalogue reste non signé et le chargement reste à qualifier.
- Une recréation L2 peut changer le LUID Windows. Le profil attend alors un nouvel enrôlement avant connexion.
- La coexistence avec DHCP exige un bail déjà vérifiable avant l’ajout d’une autre session. L’acquisition initiale en parallèle reste incomplète.
- Le changement d’adresse IP sous dérogation reste limité par l’adresse autorisée dans le profil et l’admission du relais.
- IPv6 reste à étudier sur le chemin L3 actuel.
- Le démarrage avant ouverture de session, la continuité après ouverture de session, le nettoyage des routes/DNS, le NAT et la récupération après panne restent à mesurer en exécution native.

Les preuves Ethernet historiques DATA_TRIAL restent liées à leurs propres commits et signatures de laboratoire. Elles ne qualifient pas l’ensemble des nouveaux chemins de gestion.

## Validation et livrables

Les builds du service Windows, du WPF, de l’API, de la passerelle et du Web ont réussi au cours du développement. Un scénario local ciblé a été enrichi avec les changements et relancé pour vérifier les régressions concernées. Il utilise une boucle locale et des observations construites. Aucune nouvelle campagne de VM ni installation de pilote n’a été exécutée.

- [Plan détaillé dans le worktree](../.codex/worktrees/managed-adapters/docs/PLAN_ADAPTATEURS_GERES.md)
- [Recette native courte](../.codex/worktrees/managed-adapters/docs/RECETTE_ADAPTATEURS_GERES.md)
- [Contrats et règles du module](../.codex/worktrees/managed-adapters/shared/Kermaria.ManagedAdapters/README.md)
- [Nettoyage AppData](NETTOYAGE_APPDATA_20261111.md)

## Nettoyage et décision de livraison

Le dernier relevé du nettoyage mesure 241,93 Gio libres sur C:, avec un gain net de 208,23 Gio. La V0.7, les documents, les identifiants et le MSI serveur 0.7.2 signé ont été conservés dans le projet et vérifiés. La racine AppData a été entièrement supprimée après retrait des liens et relance de l’interface qui verrouillait le dossier. L’échéance de 8 h a été dépassée.

Le lot reste ouvert. La prochaine validation décisive est le scénario Windows court avec le paquet exact signé, sur la cible de laboratoire autorisée, puis le contrôle des états réels et du retrait ciblé. La décision de livraison dépend de cette preuve.

Le [relevé WDK](PREUVE_WDK_ADAPTATEURS_GERES_20261111.md) contient les empreintes exactes. Le prévol natif a révélé l’omission du fichier de mot de passe administrateur dans la conservation initiale. Les fichiers DPAPI sont conservés. L’accès au client attend une nouvelle saisie locale sécurisée.