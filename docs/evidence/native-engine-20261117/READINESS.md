# Recette native du moteur commercial — progression du 17 novembre 2026

Périmètre : SRV-25 uniquement, fixture indépendante `Qualification Kermaria 20261117`. Aucun droit ajouté au hub MGMT existant ; SSTP/443 préservé, SoftEther SRV-24 exclu. Aucun trafic L2/L3 n'est encore qualifié par les résultats ci-dessous.

## Émission et publication natives sur 1.0.14

La création de l'émetteur et la publication GENESIS ont réussi via les confirmations de la console, sous SYSTEM. Clé publique : `806fda9c1191f394e430c2e3399316299f999546eaf086d00dadcf69d81df4ba`. L'audit sous SYSTEM relève le propriétaire `S-1-5-18` et une seule ACE d'autorisation SYSTEM/FullControl sur le fichier privé ; aucun octet de clé privée n'a été exporté.

Organisation : `org-7dff84e7-3ebc-4fa1-8423-b77a0920af26`, hub `hub-f6644268-2305-46bb-a645-26af7c332e03`, autorité `authority-ff550940-a6aa-4bf8-a3b2-7f7cb92b5e9a`, révision 1. Certificat client épinglé `1051d3d2269a42506590958f772b6a0394ad559096451922b7807f9326dca3fb`, port interne 2900648088, VLAN virtuel 4017, MAC `02:17:11:00:00:02`, modes L2 et L3. Routeur de fixture port 1079948718, MAC `02:17:11:00:00:01`, paire privée `10.254.217.0/30`, deux règles explicites client ↔ routeur. Deux sessions maximum, file de 64. Politique publiée avec expiration au 24 novembre 2026 à 12:42:48 UTC, soit sept jours ; l'approbation d'action reste distincte et limitée à quatre heures.

Profil candidat : `profile-ca0e7bc6a88245f6b00daed02b58c0b4.json`. Il ne prouve ni installation client, ni présence d'adaptateur, ni connexion.

Les fichiers publics d'ancrage et de checkpoint ont été placés par une tâche ponctuelle signée sous SYSTEM, dans deux dossiers de qualification distincts, puis inspectés, revus et enregistrés par la console. Le serveur a vérifié la chaîne. Les empreintes sont conservées dans `trust-placement.json`. Cette opération reste sur la même machine et ne prouve aucune garde extérieure indépendante. La tâche ponctuelle a été retirée après sa fin avec code 0 ; script et résultat sont conservés.

## Installation du moteur : refus puis diagnostic

La préparation et la validation statique ont réussi pour TLS/TCP `192.168.100.225:18443`, contrôle local 19443, mTLS et politique sélectionnée dans le catalogue vérifié. Une expiration de session a d'abord produit HTTP 401 ; aucune installation n'avait commencé. Après reconnexion, l'installation a réellement atteint `--check-config`, puis a été refusée avec HTTP 409 / `engine_config_rejected`. Aucun service moteur n'a été créé ; le marqueur d'intention de l'opération reste conservé.

Cause confirmée : le sous-processus Windows PowerShell 5.1 utilise .NET Framework, qui n'expose pas `System.IO.Path.IsPathFullyQualified`. Le contrôle de protection s'arrêtait donc avant l'initialisation du moteur. Le correctif remplace cet appel par un préfixe de chemin absolu de lecteur local compatible ; le refus des flux alternatifs, des volumes non fixes, des reparse points, des propriétaires et ACL non autorisés reste en place.

La comparaison signée sous SYSTEM, avec le même fichier préparé SHA-256 `913993695C4A694D7140FDEAA275C705F1E11EA2EF462B384DB0C1481D4CA4FC`, montre :

| Exécutable | Résultat natif de `--check-config` |
| --- | --- |
| Installé 1.0.14 | code 1, `commercial protected-path verification failed` |
| Candidat de qualification corrigé | code 0, configuration et politique signée vérifiées, aucun listener démarré |

Le détail est dans `native-preflight-comparison.json`. Les deux journaux comparés sont inchangés, le service moteur est absent avant et après, et aucun listener n'est observé sur 18443/19443 avant ou après. Le candidat n'a remplacé aucun binaire installé. Son succès de contrôle n'est pas une preuve TLS, KVP ou de trafic.

Prochaine étape : déployer le paquet signé contenant ce correctif, installer le service arrêté avec l'API du produit, démarrer et vérifier sa sonde réelle. Ensuite seulement : TLS/mTLS propre au moteur, sessions KVP, trafic Windows L2/L3, révocation/reconnexion, puis HA et mises à jour séparément. Les prérequis client et pilote restent à vérifier ; ils étaient absents sur SRV-25 lors de l'inventaire initial.

## Conservation et captures

Les huit cas du prédicat de chemin Windows PowerShell 5.1 sont dans `path-guard-negative-cases.json` : chemins locaux absolus acceptés, formes relatives/UNC/device/ADS refusées. Ce test ne lit aucun fichier ; la comparaison native complète ci-dessus reste la preuve de validation des matériaux réels.

La sauvegarde avant 1.0.15 a été exécutée sous SYSTEM sur SRV-25, avec copie locale des 39 fichiers et conservation des descripteurs. Les identifiants, l'historique et le blob DPAPI de custody sont identiques à la source ; le propriétaire SYSTEM est conservé. Aucun contenu de clé en clair ni fichier privé n'a quitté SRV-25. Voir `backup-before-1015.json`. Aucun retour à un ancien journal n'est prévu.

| Capture | Portée |
| --- | --- |
| `issuer-review.jpg` | Ancienne revue de quatre heures, non confirmée et remplacée à la demande de l'utilisateur |
| `issuer-seven-day-review.jpg`, `issuer-custody-failure-1013.jpg` | Revue puis refus sous 1.0.13 ; aucune émission réussie à déduire |
| `issuer-review-1014.jpg`, `issuer-created-1014.jpg` | Revue fraîche puis création réelle de l'émetteur sous 1.0.14 |
| `genesis-review-1014.jpg`, `genesis-published-1014.jpg` | Revue puis publication réelle, sans preuve de trafic |
| `trust-registration-review-1014.jpg`, `trust-registered-1014.jpg` | Vérification de chaîne et enregistrement des références sur la même machine |
