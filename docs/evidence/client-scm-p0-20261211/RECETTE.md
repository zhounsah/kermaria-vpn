# P0 client Windows — démarrage SCM sur installation neutre

11 décembre 2026, Europe/Paris. Base `8bef4699`, branche `codex/p0-client-scm`.

Le MSI 1.0.20 contient quatre services `StartType=3`, l’updater `StartType=4` et un `StartServices` conditionné par l’octroi facultatif de l’accès Windows. Le [relevé natif du 1.0.20](../qualification-infra-20261210/CLIENT-WINDOWS11.md#démarrage-sans-session) signale SCM 7023 quand le tunnel de cette version est forcé en automatique. La règle SCM du binaire explique ce refus.

## Nouveau contrat

- Politique, gestion de notification, tunnel et superviseur sont des services automatiques LocalSystem. Le tunnel dépend de la politique. Le superviseur dépend de la politique, du gestionnaire de notification et du tunnel. Le gestionnaire de notification reste un service local de session 0 et ne lance pas une interface de session.
- Windows Installer installe les services et programme leur récupération avant `StartServices`, à l’intérieur de la transaction. La création facultative de l’accès Windows conserve sa condition, sa journalisation et son rollback. L’updater reste désactivé et sans action de démarrage ou de récupération attribuée par ce MSI.
- Le tunnel canonique accepte les modes automatique et manuel explicite sous SCM, exige LocalSystem et continue de refuser les autres modes. Les modes historiques et LAB gardent leurs propres règles. En l’absence de profil et de politique de démarrage, le contrôleur reste au repos et l’admission reste fermée. Une politique de démarrage déjà configurée reste soumise aux contrôles existants.
- La récupération WiX Util des quatre services configure deux redémarrages à 10 secondes, puis aucune action, avec remise à zéro du compteur après un jour. L’arrêt demandé reste normal. L’écriture native des actions de récupération et leur déclenchement effectif après une défaillance restent à observer sous SCM. La fixture confirme le code de sortie après erreur d’un worker et le retour propre après arrêt. Elle ne démontre pas l’effet de ce code sur les actions de récupération natives.

## Mise à niveau et retour

Les identités de famille MSI, de composants et les noms de services sont conservés. Le contrôle de propriété précédent reste avant `InstallInitialize`, la désinstallation du prédécesseur dans la transaction avant `InstallFiles`. Le nouveau démarrage se situe après les actions `KEEP`/`RESET` et l’accès facultatif. L’extension WiX génère des actions d’application différée sous SYSTEM et de retour arrière. Les profils, données et droits existants suivent leur parcours normal. Une réparation qui réinstalle les composants de service peut les redémarrer par `StartServices`, conformément à la sélection des composants.

La restauration exacte de l’état SCM initial après une mise à niveau interrompue reste à vérifier avec le 1.0.20 comme prédécesseur. Ses services sont manuels et son propre démarrage MSI dépend de l’option d’accès. Les tables du successeur ne prouvent donc pas que le prédécesseur reviendra immédiatement `Running` après annulation. Recette requise après intégration sur banc isolé : installation vierge et reboot sans session, refus d’un accès non accordé, arrêt normal et reprise, défaillance de processus et relecture de la récupération, upgrade `KEEP` puis annulation tardive avec comparaison des modes et états SCM, images et SHA des données. Relever l’updater `Disabled/Stopped` et l’absence de tunnel sur la fixture neutre.

## Preuves locales

| Contrôle | Résultat |
|---|---|
| Agent Release avec avertissements bloquants | 0 erreur, 0 avertissement |
| `--canonical-root` | PASS, lectures réelles de la racine absente, zéro profil et accès, aucun démarrage VPN configuré, pas de création, modes SCM et cycle d’arrêt sur fixture |
| `--managed-shutdown` | PASS sur doubles |
| Entrée `--service-tunnel` sous compte non SYSTEM | Refus avant le dispatcher SCM |
| `test_authoring.py` | 12 PASS, 1 cas historique ignoré puisque l’identité est déjà neutre |
| `Test-MsiTables.py` sur MSI de fixture non signé | PASS, WiX 5.0.2, payload inerte, dépendances SCM, ordre, récupération et rollback inscrits dans les tables |

Le projet de tests C# possède deux avertissements préexistants CS7022. Le build normal du projet et l’exécution des deux tests ciblés passent. Aucun accès invité, aucune installation locale ou signée, aucun démarrage de service produit, aucun trafic.

## Candidat de recette 1.0.21

Construit et signé sur RDC-07 depuis `e78644f0086a63f3a125911fe758db6c067cc40c`, produit `{20847B8E-448B-477E-9490-F6103ECAACF1}`, SHA-256 `F0A35B37628A7F2E3F3C6F5D5D80CFE4EAD41BF68CB8381351DA979BDE0C6125`. La chaîne de signature passe avec révocation en ligne `Online / ExcludeRoot / NoFlag`. Les tables Windows Installer sont vérifiées dans le MSI signé. L’audit du payload analyse 1 118 fichiers. Le candidat et sa provenance sont conservés dans `Releases/Client/1.0.21/Recette-interne/`. Les scénarios natifs restent suivis séparément.

La lecture du cabinet du MSI signé vérifie les 1 118 empreintes par comparaison de leur inventaire avec le manifeste. Le reçu d’extraction est conservé dans `.codex/builds/client-msi-1.0.21/extraction-verification.json`.

**PASS installation vierge.** Sur KVP-CLI-MSI-1210, Windows 11 Pro 25H2 build 26200 hors réseau, la 1.0.21 termine à code 0 sans opt-in d’accès, avec quatre services Auto/Running sous SYSTEM en session 0. Le service de mise à jour est Disabled/Stopped. L’IPC indique `Idle`, aucun profil ni autorisation, et une demande de connexion à un profil inconnu est refusée. Secure Boot est actif et HVCI est inactif sur ce banc. Le premier relevé après reboot est arrêté par une erreur du collecteur d’événements. Son résultat global demeure non concluant au-delà de l’installation. [Reçu du premier passage](../qualification-infra-20261210/client1021-neutral-autostart-native.json)

**PASS reboot avant ouverture de session, réparation, annulation de réparation.** Deux ouvertures PowerShell Direct en session 0 et aucune session interactive sont observées après le boot de 07 h 57 min 23 s à Paris. Les quatre services remontent seuls en Auto/Running sous SYSTEM et le client reste `Idle`, sans profil ni droit. L’updater reste Disabled/Stopped. La réparation rend 0 et attribue quatre nouveaux PID. L’annulation suivante atteint `InstallInitialize` et `InstallFiles`, demande l’annulation après 25 messages d’action et 2 287 messages de progression, rend 1602 et retrouve les quatre PID, images et états d’avant l’annulation. Le point froid `df42a03c` et sa filiation sont conservés, VM `Off` sans NIC. Ces résultats couvrent Windows 11 sous Secure Boot, HVCI inactif. La reprise SCM après crash, l’annulation de mise à niveau et le trafic Always On restent ouverts. [Reçu Windows Installer et redémarrage](../qualification-infra-20261210/client1021-prelogon-repair-rollback-native.json)

**PASS récupération SCM, désinstallation et réinstallation.** Après l’arrêt inattendu ciblé du service de notification, SCM journalise l’événement 7031 et le service retrouve l’état Running avec un nouveau PID après 12,42 s. Les trois autres PID et l’état IPC `Idle` sans profil ni droit sont préservés. La désinstallation rend 0 et retire le produit, ses services et ses images. La réinstallation vierge rend 0 et relance les quatre services Auto sous SYSTEM. L’updater reste Disabled/Stopped. [Reçu récupération et cycle](../qualification-infra-20261210/client1021-scm-recovery-and-reinstall-native.json)

**Mise à niveau 1.0.20 → 1.0.21 sur données peuplées non exécutée.** Le prévol rejette l’inventaire initial du checkpoint `ddc2e53b…` avant Windows Installer. Le test doit départager le prédicat sur l’inventaire des deux profils et l’intention de démarrage avant de pouvoir mesurer la continuité et l’annulation d’une mise à niveau. La VM est Off sans NIC à 08 h 16 min 44 s Paris, restaurée sur `df42a03c-616c-49e7-b6bc-89547fbd2aaf`, avec parent vérifié et trois checkpoints préservés. [Reçu du prévol et de la restitution](../qualification-infra-20261210/client1021-populated-upgrade-blocked.json)
