# Observation locale SSTP RRAS

La sonde est consultative et ne démarre ni service ni connexion. À utiliser
uniquement sur un serveur RRAS dont la lecture est autorisée, avec une session
déjà présente et le projet de tests préalablement compilé :

```powershell
dotnet run --project windows/server/Kermaria.Rras/Tests/Kermaria.Rras.SnapshotTests.csproj -c Debug --no-build -- --read-native-sstp
```

La sortie JSON donne l'état et l'erreur native éventuelle, le nombre de lignes
de type SSTP, le nombre de lignes SSTP inexploitables et le nombre de projections
SSTP/EAP/IPv4 complètes selon le décodeur. `null` signifie indisponible : ce
n'est pas zéro. Une ligne SSTP incomplète peut correspondre à un champ absent,
une méthode ou une projection différente, ou un état refusé par le décodeur ;
le compteur ne distingue pas ces causes. Une page partielle, incohérente ou
avec GUID ou handle invalide ou dupliqué est indisponible en entier.

Pour examiner les lignes complètes uniquement, l'opérateur peut remplacer
`--read-native-sstp` par `--read-native-sstp-details`. Cette option affiche
GUID, utilisateur et domaine **rapportés** par RRAS, adresses, index d'interface,
heure de début et types EAP de la même ligne. Ces données peuvent être sensibles :
ne pas publier la sortie et contrôler son stockage et son accès. Les lignes
incomplètes ne sont pas détaillées. La capture n'est ni atomique ni durable.

`authenticatedPrincipalAttested` et `admissionEnabled` restent toujours
`false`, y compris quand une ligne est complète. Le nom/domaine et la méthode
rapportés n'établissent ni le principal EAP effectivement consommé par le
client, ni sa correspondance avec le profil, le bail, une identité Kermaria ou
une politique. Le GUID client de corrélation et le GUID serveur ne sont pas
supposés interchangeables. Aucun `Connected`, accès ou droit n'est déduit.

Microsoft décrit les champs utilisateur, domaine et GUID dans
[`RAS_CONNECTION_4`](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ras_connection_4).
Le [protocole MS-RRASM](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrasm/023913fc-f438-47c9-a52b-6e45e0190c6c)
décrit le niveau 4, mais la page Win32 de
[`MprAdminConnectionEnum`](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/nf-mprapi-mpradminconnectionenum)
ne liste que les niveaux 0 à 3. La disponibilité du wrapper niveau 4 reste à
vérifier sur le serveur cible ; son erreur native est conservée.

Pour une infrastructure utilisant NPS, Microsoft indique que l'événement de
sécurité 6272 peut signaler une tentative VPN acceptée sur le serveur RADIUS
([documentation VPN/NPS](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-nps-extension-vpn)).
Cette source est conditionnelle à l'architecture et à la journalisation. Les
références consultées ici ne documentent pas de clé associant sans ambiguïté
cet événement au GUID de la ligne RRAS et au principal EAP consommé sur le
handle client. Une proximité temporelle, un nom ou une adresse partagée ne
suffisent pas à établir cette liaison. Aucune lecture NPS n'est effectuée par
cette sonde. Une source et une corrélation de bout en bout restent à établir
avant toute qualification ou décision d'admission.

## Vérification hors ligne d'un reçu de corrélation

Le projet de recette accepte un reçu JSON sur son entrée standard. Assembler le
reçu à partir de captures existantes, dans un emplacement privé. Le reçu contient
trois champs racine.

| Champ | Donnée à reprendre |
| --- | --- |
| `client` | `status` et `correlationId` du résultat `WindowsSstpEapObservation`, `rasHandle` (entier signé) et `entryId` de la requête correspondante, puis `clientIp`, `serverIp` et `clientEapType` de la projection PPP négociée sur ce même handle. Utiliser les IPv4 en décimal pointé canonique et le type EAP externe côté client. Transcrire `null` pour une IPv4 serveur absente de la projection. |
| `rrasSessionId` | GUID de la ligne serveur proposée pour le rapprochement. Le choisir dans la capture RRAS indépendamment du GUID client. |
| `rras` | Objet JSON produit par `--read-native-sstp-details`, avec état, erreur, compteurs et lignes. |

Le résultat client public restitue l'état et le GUID de corrélation. Les champs
de projection doivent provenir du relevé de recette correspondant. Une capture
limitée au statut et au GUID laisse le reçu incomplet.

```powershell
Get-Content -Raw -LiteralPath 'recu-sstp-prive.json' -Encoding UTF8 |
    dotnet run --project windows/server/Kermaria.Rras/Tests/Kermaria.Rras.SnapshotTests.csproj -c Debug --no-build --no-restore -- --check-sstp-correlation-receipt
```

Le code 0 et l'état `ConsistentProjection` indiquent la concordance des deux
IPv4 PPP et du type EAP client externe sur la ligne RRAS désignée. Le code 1
distingue notamment l'observation client refusée, les détails serveur absents,
la ligne introuvable, l'erreur native RRAS reprise du reçu et les champs
divergents. Le lecteur refuse les clés JSON dupliquées et borne le reçu à
1 048 576 caractères.

Le verdict garde `sessionLinkAttested`, `authenticatedPrincipalAttested` et
`admissionEnabled` à `false`. Le nom et le domaine rapportés, le type EAP
interne et l'éventuelle égalité des GUID n'entrent pas dans la comparaison.
Le résultat restitue seulement l'état et l'erreur RRAS éventuelle avec ces
trois indicateurs. Le mode hors ligne lit le reçu local sur l'entrée standard.

La fixture ciblée construit le JSON serveur avec le formateur détaillé existant.

```powershell
dotnet run --project windows/server/Kermaria.Rras/Tests/Kermaria.Rras.SnapshotTests.csproj -c Debug --no-restore -- --sstp-correlation-receipt-fixtures
```

Le 12 décembre 2026, sous .NET 10.0.405, les 19 cas de la fixture passent.
Le mode sur entrée standard retourne le code 0 sur une concordance synthétique
et le code 1 après modification du type EAP client. Les trois indicateurs
restent à `false` dans les deux sorties. La validation porte sur le lecteur
du reçu et les champs comparés. La première preuve native attendue reste une
capture RRAS niveau 4 et une observation RAS/PPP sur le couple Windows visé.
