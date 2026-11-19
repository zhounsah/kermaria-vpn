# Import administrateur d’une connexion commerciale

19 novembre 2026. Base de travail : `362f8839`, dépôt officiel sur `main`.

## Parcours ajouté

Le client actif propose « Importer une connexion VPN ». Un administrateur élevé sélectionne le fichier JSON exporté par la console, fournit l’URL CRL si aucune configuration compatible n’est déjà connue, puis examine le serveur, l’organisation, le hub, la méthode d’authentification et l’autorité racine. Les empreintes restent consultables dans une section dépliable. Une case d’approbation explicite est nécessaire pour importer.

Si le client est ouvert sans élévation, il lance son propre assistant par le mécanisme Windows `runas`. L’élévation ne crée aucun droit VPN, ne provisionne pas de certificat client et n’autorise pas automatiquement un compte Windows ordinaire à contrôler les services. Les contrôles locaux `client-access.json` et les autorisations du serveur restent applicables. L’import n’établit aucune connexion et ne configure ni démarrage automatique, ni carte, route, DNS ou pont.

Le fichier de profil et ses empreintes ne prouvent pas indépendamment leur origine. L’assistant le signale et demande la vérification auprès de l’administrateur. Il ne prétend pas avoir validé la chaîne du serveur à distance. TLS, certificats, politiques signées, admission, droits L2/L3, révocation et anti-rejeu restent contrôlés par les chemins existants lors de la connexion.

## Validation et persistance

Les deux niveaux IPC, superviseur et moteur, imposent SYSTEM ou un administrateur élevé pour la revue et l’import. Les requêtes sont bornées et strictes. Les documents LAB, méthodes non commerciales, profils multiples, paramètres réseau incompatibles, racines invalides, clés privées et transports hors du périmètre TLS direct sont refusés.

La revue conserve le profil typé exact en mémoire. Le jeton aléatoire est lié au SID de l’administrateur, expire après deux minutes et est consommé une seule fois. La confirmation refuse une configuration locale modifiée et revalide le profil. Le fichier source n’est pas rouvert pendant cette confirmation. L’import tient le verrou d’intention de connexion utilisé par la reconnexion automatique et exige un moteur au repos.

Chaque ajout est publié atomiquement dans `imported-profiles/<id>.json`, sans écrasement. Le chargeur agrège ces fichiers avec l’ancien `profiles.json` et refuse les doublons ou dépassements de bornes. L’ancien document n’est jamais réécrit par l’import, y compris en présence d’un rédacteur administratif externe. Si ce dernier crée le même identifiant, le doublon provoque un refus du chargeur ; aucune réparation ou suppression automatique n’est effectuée.

La configuration de révocation est privée et séparée par profil. Son checkpoint est partagé par émetteur : un historique global ou déjà importé pour la même racine est conservé, indépendamment du nom de scope. Plusieurs chemins historiques distincts pour cette racine provoquent un conflit à résoudre explicitement. Aucun checkpoint n’est réinitialisé ou remplacé par l’import.

L’approbation est inscrite durablement dans le journal avant publication. Aucune écriture d’audit n’est requise après le point de commit. Une réponse IPC perdue peut laisser un résultat inconnu côté interface : celle-ci invalide la revue et demande de vérifier la liste des profils avant de recommencer. Elle n’affirme pas que l’import a échoué et ne rejoue pas automatiquement la confirmation.

## Preuves exécutées

Voir [les commandes, sorties et captures](evidence/profile-import-20261119/README.md).

- 59 contrôles de validation, jetons/SID/expiration/rejeu, source immuable, conflits, préservation des profils et sélection de checkpoint. Le stockage de ces contrats est un double en mémoire ; un fichier public réel et le refus d’une destination appartenant à l’utilisateur sont aussi éprouvés.
- 15 nouveaux contrôles WPF natifs de l’assistant avec service injecté : cible affichée, consentement obligatoire, expiration, champs figés, conflit, nouvelle revue et succès modal. Les 20 contrôles WPF du lot précédent passent également. Aucun IPC, UAC ou VPN réel dans cette suite.
- 19 contrôles natifs élevés sur RDC-07, après vérification de la cible et de l’élévation par le connecteur local. Les seules écritures sont dans un nouveau dossier `ProgramData/KermariaVPN-Import-LAB-<uuid>` : ACL de production, publication sans remplacement, chargement réel par `L3ActiveProfiles`, chargement de confiance par `CandidateVpnRevocation`, stockage vierge et stockage existant, ancien document et checkpoint conservés, ancienne CRL refusée après import. Le dossier de fixture a été supprimé, absence vérifiée. Aucun service installé, magasin de certificats, adaptateur ou configuration réelle n’a été changé par cet essai.
- Le test du checkpoint conserve une CRL numéro 3, refuse une CRL numéro 1 encore valide et vérifie aussi quatre accès concurrents au même checkpoint sur une fixture distincte. Il utilise le vérificateur existant, sans implémentation cryptographique ajoutée.
- Suites client, liaison de connexion (`--connection-snapshot`), profils administrés/MTU (`--managed-local`) et racine publique (`--profile-trust-root`) passantes ; builds Release client et ServiceHost sans erreur ni avertissement.
- Assistant réellement rendu et inspecté sous Windows : serveur, racine et avertissement sur l’origine visibles ; bouton Importer désactivé avant consentement. Capture explicitement `LAB_ONLY`.

Une sous-tâche a implémenté la fenêtre dans son fichier dédié, puis effectué une revue statique des nouveaux chemins de stockage et IPC. Le responsable principal a intégré, corrigé les constats et exécuté les vérifications ci-dessus. Aucune exécution indépendante des tests par le relecteur n’est revendiquée. Le skill `review-agent` reste introuvable ; la revue a été manuelle.

## Portée restante

Le raccordement d’import est implémenté et son stockage protégé est éprouvé nativement sur fixture. L’enchaînement complet UI non élevée → UAC → services installés → import → connexion VPN n’a pas été exécuté. Aucun nouveau MSI ni déploiement n’est livré dans ce lot. Les droits locaux du compte Windows ordinaire restent à configurer explicitement ; ils ne sont pas ouverts par l’import.

La prochaine recette décisive doit livrer ensemble client, superviseur et moteur dans un laboratoire autorisé, importer un profil depuis la console par le parcours normal, puis établir une connexion L2 avec bail du DHCP distant, trafic, révocation et reconnexion. Une découverte authentifiée permettant la saisie directe « serveur + compte » reste distincte de cet import de fichier.

Les caches du lot sont identifiés sous `.codex/profile-import-20261119`. Les cibles de nettoyage précédemment refusées, notamment les sorties du projet `UiTests`, n’ont pas été supprimées ni retentées sous une autre forme. Le dernier MSI local est conservé.
