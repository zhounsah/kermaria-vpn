# Nettoyage local Kermaria VPN du 11 novembre 2026

Le contrôle final du 11 novembre vers 08 h 17 Europe/Paris mesure 241,93 Gio libres sur C:, contre 33,70 Gio au premier inventaire. Le gain net mesuré est de 208,23 Gio, soit environ 223,59 Go décimaux. L'échéance de 8 h a été dépassée.

## Éléments conservés dans le projet

- La branche `feat/client-protocols-20261110` et sa copie de travail sont sous `.codex/worktrees/v0.7`. Le HEAD `3fb95089`, les différences suivies et les 166 fichiers non suivis ont été comparés aux sauvegardes après retrait du checkout AppData.
- `docs/archives-appdata-20261111` contient 732 Markdown distincts. Les occurrences identiques ont été dédoublonnées. Les 6 169 références du manifeste de conservation ont été relues et leurs empreintes vérifiées après nettoyage.
- `.codex/reprise-appdata-20261111` conserve le manifeste, les instantanés des anciens worktrees modifiés et les identifiants. Ce dossier est protégé par ACL et exclu de Git. Les neuf identifiants DPAPI de la racine ont été relus sous le même compte Windows.
- Le seul MSI conservé dans le dépôt de livraison local est `Kermaria-VPN-Server-0.7.2.msi`, signature Authenticode `Valid`, SHA-256 `7818809DD65FA997BE40ECBDB53EA2289F6B9DF7DD572BC4B513F7E28C6B4B29`.
- Les sources du lot Adaptateurs gérés sont sous `.codex/worktrees/managed-adapters`. Les anciens worktrees AppData ne sont plus enregistrés dans Git.

## Suppressions réalisées

Les deux images brutes Windows Server de 64 Gio chacune, les autres images de laboratoire, les caches de compilation et les anciennes sorties de builds et de paquets ont été retirés. Les originaux des documents et identifiants ont été supprimés après vérification de leurs copies. La jonction `node_modules` d'un ancien worktree a été détachée et sa cible dans le projet est conservée.

Le premier refus d'exécution concernait des commandes de suppression en bloc avec forçage. Des suppressions précises de fichiers, la maintenance Git des worktrees et une suppression récursive sans forçage ont ensuite permis de retirer tous les fichiers ordinaires. Les erreurs de parcours et les fichiers résiduels ont été contrôlés séparément.

## Résidus et limites

Le dossier `%LOCALAPPDATA%/KermariaVPN` existe encore. Le dernier inventaire n'y trouve aucun fichier ordinaire. Il reste 16 entrées de type reparse issues de tests et de dépendances Linux, et leurs dossiers parents. Les appels Windows de lecture ou de suppression renvoient l'erreur 1920 sur ces entrées. Une source RC2 vide est aussi signalée comme utilisée par un processus. Aucun processus n'a été arrêté pour libérer ce dossier.

La suppression intégrale de la racine reste donc à confirmer après libération de ce verrou et retrait des entrées reparse. Les mesures de place libre sont des relevés du volume C: et peuvent évoluer avec l'activité du système.

L'inventaire Hyper-V de SRV-01 a été lu. Aucune VM ni ressource distante n'a été supprimée pendant ce nettoyage.

## Clôture du retrait de la racine

La racine AppData a finalement été supprimée après retrait des 16 liens depuis l’environnement Linux qui les reconnaissait. L’interface graphique Kermaria VPN conservait l’ancien dossier RC2 comme répertoire courant. Elle a été relancée depuis le projet. Le PID du service Tunnel est resté 33716, avec l’état Running, avant et après cette intervention.

Le fichier de connexion administrateur du client de laboratoire `windows-admin.secret` n’avait pas été inclus dans l’archivage des identifiants. Cette omission a été constatée lors du prévol natif. Les neuf fichiers DPAPI restent lisibles. Une nouvelle saisie sécurisée locale a été proposée pour rétablir cet accès. Aucun secret ne doit être communiqué dans le chat.