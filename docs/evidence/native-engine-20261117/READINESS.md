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

## Service 1.0.15 et surveillance PKI — résultat non qualifié

Le MSI 1.0.15 a été installé avec code 0, identifiants et historique conservés. L'API a ensuite créé le service moteur arrêté, manuel, LocalSystem. Le premier démarrage a été refusé avant raccordement SCM : les ACL héritées de TrustedInstaller sur les dossiers publics du paquet étaient incompatibles avec `CommercialHostConfig.ReleaseDirectory`. Les ACL des seuls dossiers `Server`, `engine` et `host` ont été sauvegardées, puis protégées et débarrassées de ces ACE ; le répertoire global Program Files et les données privées n'ont pas été modifiés. Le contrôle du host a alors réussi. L'authoring MSI suivant applique explicitement une DACL protégée et héritable à la seule racine du produit pour éviter cette dépendance à l'héritage d'une installation neuve.

Le service a atteint Running et l'événement `ready / TLS_CNG_COMMERCIAL` ; des écouteurs réels ont été observés sur 192.168.100.225:18443 et 127.0.0.1:19443, tandis que SSTP restait sur 443. Mais la surveillance a ensuite fermé le moteur avec `client_pki_watch_failed`. **État après cet essai : service Stopped, pas de qualification de fonctionnement stable, TLS/KVP ou trafic.** Les lectures de sessions n'ont pas abouti à un instantané moteur exploitable.

Les diagnostics suivants ne reproduisent pas ce refus : contrôle des chemins sous SYSTEM avec verrou de lecture du fichier de configuration (environ 1 seconde, code 0), trois appels du vrai contrôle Rust borné, surveillance asynchrone pendant six secondes, puis deux cycles serveur isolés sur loopback 18444/19444 avec copies de journaux. Ces deux derniers sont restés actifs huit secondes, avec et sans Job Object, puis ont terminé proprement avec code 0. Les journaux réels sont inchangés. Cela **ne démontre ni la cause du refus SCM ni une correction de la surveillance**.

Le paquet de diagnostic suivant ajoute le numéro du contrôle, sa phase, son résultat, sa durée et la distinction entre refus/worker indisponible et délai externe. Les diagnostics restent en mémoire pendant le contrôle et sont écrits après fermeture des écouteurs ; stderr ne doit pas conditionner la décision PKI. Le rapport est remplacé à chaque contrôle et gelé à la fin du watch pour éviter l'attribution d'un ancien résultat au contrôle expiré. Les budgets 1 500 ms / 2 000 ms et la cadence de 1 000 ms ne sont pas modifiés.

Les journaux réels ont maintenant une valeur anti-rejeu à conserver : le fichier `policy.state` de préparation mesure 306 octets, SHA-256 `165E05C5D3BA35C9516BCAAEEBD422F6045E4FB466CEA1B8635727927D95372B`. Toute nouvelle installation du service doit réutiliser cette préparation et ses secrets ; aucune restauration de la sauvegarde antérieure vide n'est admise pour rejouer la politique.

## Conservation et captures

### Reprise après la pause du 17 novembre

À 17:57:43 UTC, les services de gestion, moteur 1.0.17 et SSTP sont toujours Running. Le dernier événement moteur est `ready`, sans nouvelle ligne après celui-ci. La sonde conservée dans `tls-engine-1017-result.json` a négocié TLS 1.3, ALPN `kermaria/5`, le pin serveur attendu et une authentification mutuelle rapportée par Schannel. Les cas TLS 1.2 et sans certificat client ont échoué mais leur attribution complète côté serveur n'est pas établie. Aucune admission KVP ni circulation L2/L3 ne découle de cette sonde.

La VM cliente LAB_B a reçu le client MSI 1.0.2, après vérification du paquet et de la confiance de son signataire. Installation code 0 ; cinq services clients arrêtés ; aucun profil créé. L'ancien service de laboratoire et son pilote sont préservés. Une interface dédiée a obtenu 192.168.100.151 sur le VLAN de transport 100 et a atteint le port 18443 de SRV-25.

Le Planificateur de cette VM met également une tâche d'identité en attente, sans processus ni instance COM. Les indicateurs Windows relevés sont `OOBEInProgress=1` et `IMAGE_STATE_SPECIALIZE_RESEAL_TO_AUDIT` ; leur lien causal exact avec l'attente reste à confirmer. Aucun refus de politique d'exécution n'a été constaté. La tâche de diagnostic a été retirée. Un service SCM ponctuel signé, limité à trois outils/arguments et empreintes, a exécuté les opérations PKI sous SYSTEM ; reçu `isolated-lab-pki-result.json`. Il s'est arrêté et a été retiré ; aucun helper ne reste actif.

Les nouveaux matériaux appartiennent exclusivement à la fixture LAB, sans changement de la CA HOME.BZH ni export privé. Racine publique SHA-256 `A1A8480129486BBAC7D5130F7E511A1ABC3CF2C74585F3DB8A421E60ED689BFE`, CRL numéro 1 SHA-256 `85FF20E0689F7749D8D782D00D78AFFB2AE6A402405D7F51EC4E5A11E0078E3D`, serveur `2CC79B35E47B7004A3EAF4D57A0DBC47E3B8029C98E17DB866DC86D659A60747`, client `59B398C091A0A08DF7D09A0D0FE9EC852C640D5EE5BAA4BC6B3B699AEC618298`. Les feuilles couvrent sept jours et douze heures ; la CRL expire le 25 novembre à 06:08:49 UTC. La politique demandée reste limitée à sept jours.

Vérification indépendante OpenSSL : signature propre de racine avec `-check_ss_sig`, signature CRL, chaîne stricte avec `-crl_check` et usages `sslserver`/`sslclient`, nom DNS serveur exact. Tous passent. Cela valide les matériaux publics et leurs usages ; le client et le moteur réels restent à qualifier avec cette fixture. `certreq -accept` a refusé l'installation inactive de la feuille serveur, car la racine LAB ne figure pas dans la confiance Windows globale de SRV-25. Aucune racine globale n'a été ajoutée ; l'association inactive de la clé doit employer une validation de chaîne à confiance propre à la fixture, avec révocation Online, avant toute activation.

### Remplacement explicite d'un certificat dans ADVANCE

Le parcours de cycle de politique ajoute une sélection explicite de liaison et de nouveau DER public. La revue montre ancien et nouveau SHA ; l'ancien certificat perd seulement l'accès de la liaison sélectionnée. Le port, MAC, VLAN, modes, règles, voisins, autres liaisons, révocations et continuité d'autorité sont conservés. Aucun droit ni révocation globale n'est ajouté automatiquement.

La politique candidate ne peut pas dépasser l'expiration du nouveau certificat. Le fichier natif sélectionné est effacé lorsque l'autorité, l'action, la liaison ou le chemin serveur changent. Vérification du parent : TypeScript PASS, 21/21 tests PASS sans test ignoré, dont interactions FileList et limites d'expiration FR/EN avec API entièrement simulée. Revue croisée : deux P2 trouvés puis corrigés, aucun P1/P2 restant dans les deux corrections. La console déployée n'a pas encore reçu ces modifications à ce stade.

### Diagnostic 1.0.16 et garde natif candidat

Le MSI 1.0.16 a été installé avec code 0 et sa DACL protégée à la racine du produit a été constatée. Le service a atteint `ready`, puis le contrôle authentifié des sessions a répondu HTTP 200 avec une liste vide. Au contrôle PKI 287, le diagnostic a établi `protected path verification timed out`, 1 549 ms : la vérification PowerShell répétée a dépassé son budget interne. Le service s'est arrêté comme prévu. Ce résultat ne valide aucune session VPN.

Le candidat remplace uniquement la vérification périodique des chemins par des appels Win32 en lecture seule. Il vérifie propriétaires, DACL, droits des fichiers et parents, lecteur fixe et absence de points de réanalyse. Le preflight PowerShell initial, les empreintes CA/CRL, la validation de signature et de dates, la cadence d'une seconde et les budgets 1 500/2 000 ms restent conservés.

`native-guard-matrix-result.json` contient les essais SYSTEM sur SRV-25 : 11 cas isolés, dont lecture publique/confidentielle, écriture interdite, parent immédiat modifiable, suppression d'enfant sur ancêtre, jonction, ADS et fichier absent. Tous donnent le résultat attendu. Le premier essai avait une erreur de fixture : SDDL `DC` vaut 0x2, et non `FILE_DELETE_CHILD` 0x40 ; l'essai corrigé emploie le masque numérique. Les résultats initiaux restent sur le serveur.

Sur la configuration réelle, moteur arrêté et verrou de lecture maintenu, 1 000 contrôles complets consécutifs passent : médiane 11 170 microsecondes, p99 20 057, maximum 27 959 ; surveillance asynchrone six secondes réussie. Les journaux réels sont inchangés. Les sept tests locaux passent, les deux essais natifs restent ignorés par défaut. Ces mesures ne remplacent pas l'observation du service installé.

Limites de la revue : contrôle et consommation des fichiers restent distincts ; des écritures préalablement autorisées ne sont pas figées. Le délai interne ne peut pas interrompre un appel Win32 synchrone ; le délai externe provoque le refus du moteur. La surveillance continue reste conditionnée à la présence d'une PKI client, comme avant ce changement. Aucune garantie atomique supplémentaire ni qualification du mode annuaire n'est revendiquée.

Les huit cas du prédicat de chemin Windows PowerShell 5.1 sont dans `path-guard-negative-cases.json` : chemins locaux absolus acceptés, formes relatives/UNC/device/ADS refusées. Ce test ne lit aucun fichier ; la comparaison native complète ci-dessus reste la preuve de validation des matériaux réels.

La sauvegarde avant 1.0.15 a été exécutée sous SYSTEM sur SRV-25, avec copie locale des 39 fichiers et conservation des descripteurs. Les identifiants, l'historique et le blob DPAPI de custody sont identiques à la source ; le propriétaire SYSTEM est conservé. Aucun contenu de clé en clair ni fichier privé n'a quitté SRV-25. Voir `backup-before-1015.json`. Aucun retour à un ancien journal n'est prévu.

| Capture | Portée |
| --- | --- |
| `issuer-review.jpg` | Ancienne revue de quatre heures, non confirmée et remplacée à la demande de l'utilisateur |
| `issuer-seven-day-review.jpg`, `issuer-custody-failure-1013.jpg` | Revue puis refus sous 1.0.13 ; aucune émission réussie à déduire |
| `issuer-review-1014.jpg`, `issuer-created-1014.jpg` | Revue fraîche puis création réelle de l'émetteur sous 1.0.14 |
| `genesis-review-1014.jpg`, `genesis-published-1014.jpg` | Revue puis publication réelle, sans preuve de trafic |
| `trust-registration-review-1014.jpg`, `trust-registered-1014.jpg` | Vérification de chaîne et enregistrement des références sur la même machine |
