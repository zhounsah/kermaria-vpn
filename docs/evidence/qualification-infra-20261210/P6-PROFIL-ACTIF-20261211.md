# P6 Windows · profil imposé dans la réponse ClientInfo

## Preuves du client installé 1.0.20

Le service installé a importé puis énuméré deux profils de fixture, L2 et L3. Le reçu indique `Idle` et aucun exercice réseau pour cette étape. Un essai séparé a imposé le profil L3 par stratégie machine locale et observé les refus de revue, de déconnexion et de connexion à l’autre profil. Le couple serveur 1.0.66 et client 1.0.20 a ensuite établi un tunnel L2 et rejoué la reconnexion sur son propre banc. Ces reçus ne prouvent pas que l’appelant était un utilisateur standard. [Profils et stratégie](client-windows11-profiles-and-machine-policy-1020.json) · [Tunnel et reconnexion](ssl1066-l2-reconnexion-native.json)

Le lot MAN‑01 atteste un compte local standard et la préservation des ACE de l’accès IPC. La tâche S4U Limited n’a pas rendu de résultat. Secondary Logon a rapporté entre autres « Nom de répertoire non valide » et la reprise avec capture de sortie n’a livré ni reçu de sonde ni code de sortie. L’échec précède tout verdict du service client. La restitution du banc est attestée. [MAN‑01](client-windows11-man01-standard-policy-1020.json)

## Écart reproduit et correction

Le service accepte déjà deux écritures GUID équivalentes dans la politique. La réponse `ClientInfo` renvoyait la chaîne brute de la politique alors que l’appelant sélectionne un identifiant exact dans `Profiles`. Si le GUID forcé avait une casse ou une présentation différente, la fixture n’arrivait pas à sélectionner l’unique profil admis.

La réponse expose désormais l’identifiant exact du profil listé lorsqu’une seule correspondance existe, avec le même comparateur que le service. Une correspondance absente ou ambiguë conserve la restriction d’origine. La commande `Connect` emporte toujours l’identifiant exact et l’empreinte revue. La politique de disque, les droits de l’appelant et les contrôles d’admission conservent leurs contrats.

## Rejeu sur source

La fixture `--client-machine-policy` a reproduit la sélection impossible avant correction. Après correction elle passe le cycle `ClientInfo → sélection de l’ID retourné → Connect` sur les parseurs du client et du service. Les variantes GUID, le cas ambigu, le GUID absent, la casse des IDs textuels, les refus de stratégie et le hash changé sont exercés. `--connection-snapshot` passe 39 contrôles. `--commercial-profile-import` passe 94 contrôles et les contrôles locaux de lecture protégée. La publication protégée native est ignorée sous le jeton actuel, sans élévation de la sonde. Aucun nouveau résultat d’une session utilisateur standard du MSI installé ni aucun déploiement.

Rejeu d’intégration sur `main` le 11 décembre, sous .NET 10 sur RDC-07. Construction Release et les trois scénarios ci-dessus terminent avec le code 0. Le passage avec `-warnaserror` échoue sur les deux entrées `Main` préexistantes de `L3QualificationRouting.cs` et `L3QualificationTests.cs` (`CS7022`). Les deux fichiers sont absents du lot P6.
