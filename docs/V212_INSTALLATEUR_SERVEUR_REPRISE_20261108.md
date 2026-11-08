> **Résultat final du 8 novembre 2026 :** les constats préparatoires ci-dessous sont historiques. Le paquet `server-final-ps51-fixed.zip` a ensuite passé nativement installation, désinstallation avec données conservées et réinstallation sur la VM serveur, entre 17:13:30 et 17:13:53 UTC, puis reboot avec service `Running / Auto`. Le défaut de lecture du manifeste sous Windows PowerShell 5.1 a été reproduit et corrigé dans `b7f4980a`. L'ancien exit 1 sans journal causal ne peut pas être attribué rétrospectivement avec certitude. Les nouveaux journaux sont conservés ; voir `V212_NATIVE_UPDATE_20261108.md` pour la qualification complète et la livraison finale.
# V2-12 — correctif installation et désinstallation serveur

Correctif non committé, limité à Install.ps1, Uninstall.ps1 dans server/quic-service-l3-active-package et ce document. Les modifications ont commencé après confirmation de la fin du build B, depuis le HEAD alors observé aabdf176. Aucune mutation VM, signature ou reconstruction de paquet n'a été exécutée pour ce correctif.

## Comportement préparé

- Installation : création SCM en Automatic, contrôle CIM Auto/LocalSystem et chemin d'image exact entre guillemets, sans démarrage immédiat.
- Réinstallation : le nouveau mode explicite -ReuseExistingData remplace -ProvisioningDirectory ; les deux pins restent obligatoires. Il valide l'identité V212, les droits, les chemins sans reparse point, le relais existant lié à son pin, la clé de politique et le provisionnement cryptographique. Il remplace le relais et ajuste binarySha256 sans écraser identités, politiques, état ou journaux. Les anciens relais/configuration sont conservés en fichiers .bak protégés. Les remplacements sont distincts : une interruption peut laisser un état partiel à traiter de façon coordonnée.
- Désinstallation : source.json, manifeste complet, empreintes, signatures, concordance du désinstallateur exécuté, configuration et relais des données, droits et chemins sont validés avant arrêt. La propriété SCM exige le nom V212, LocalSystem et l'image exacte sans arguments ; elle est relue avant arrêt et suppression. Ambiguïté et fichiers programme non revendiqués sont refusés.
- Retrait par défaut : service et programme seulement ; les données sont conservées pour -ReuseExistingData. -RemoveData retire explicitement les données V212 pendant cette même désinstallation ; pour la recette, une sauvegarde protégée vérifiée est préalable. Il ne nettoie pas des données orphelines sans manifeste programme permettant de prouver leur propriété. Aucune cible V211 n'est ajoutée.
- Journal optionnel -LogPath : fichier nouveau, sur disque local, hors paquet/programme/données/provisionnement ; parent existant avec DACL protégée Administrateurs/SYSTEM. JSONL limité à utc, operation, product, stage et result, aussi émis sur le flux Information. Aucun transcript, argument, configuration, texte d'exception ou sortie brute du vérificateur n'est enregistré. La sortie du vérificateur est parsée ; seul le résultat de validation est journalisé. Aucun fichier existant n'est écrasé.

Les noms de service, exécutables et scripts sont conservés. Build-Package.ps1 et sa procédure de signature puis calcul du manifeste sont inchangés.

## Prérequis de qualification à reprendre par le propriétaire

La pose actuelle a reçu le hotfix relais audit 874b8180 par remplacement ciblé. Son manifeste initial peut diverger des fichiers présents. Le nouveau désinstallateur refusera cette divergence ou un self-hash différent : il ne doit pas servir à retirer cette ancienne pose modifiée. Ne pas éditer l'ancien manifeste ou y copier les nouveaux scripts pour forcer la validation. Le propriétaire gère séparément cette transition.

La qualification porte sur une nouvelle pose complète issue du paquet corrigé, signée et accompagnée de son manifeste concordant. Le build existant exige des sources suivies propres : intégrer le correctif par coordination, puis reconstruire depuis la révision retenue. Aucun assemblage de nouveaux scripts avec un ancien manifeste.

Après A→B, la fenêtre contrôlée est prévue sur la VM serveur LAB existante c31f4734-7a60-4851-8925-a4c70175a0e1 ; aucune nouvelle VM ni création/restauration de checkpoint n'est prévue. Le propriétaire établit les sauvegardes protégées et le retour arrière, puis qualifie installation, démarrage contrôlé, survie effective au reboot, retrait avec conservation des données et réinstallation explicite. Le retrait -RemoveData est un cas distinct après sauvegarde vérifiée. Les refus antérieurs et la préservation V211 restent applicables.

## Validation locale

Huit scénarios locaux ont réussi sur fichiers temporaires : refus de chemin SCM avec arguments étrangers, fichier altéré au regard du manifeste, configuration V211 et jonction ; conservation des données octet pour octet par défaut ; retrait explicite des seules racines de fixture ; réinstallation avec conservation des identités/journaux et rebinding du pin ; refus de réutilisation implicite.

SCM, ACL, Authenticode et vérification cryptographique sont des doubles dans ces scénarios. Les comparaisons et remplacements de fichiers ainsi que le traitement des jonctions ont été exécutés localement. Les contrôles de syntaxe PowerShell 7/Windows PowerShell 5.1 et le diff sont vérifiés avant livraison. Aucun essai natif d'installation/désinstallation/reboot ni GO opérationnel n'est revendiqué.

La cause de l'exit 1 historique reste non établie ; ce correctif répond aux comportements Auto, journalisation, propriété de retrait et réutilisation explicitement demandés.
