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
