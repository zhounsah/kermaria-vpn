# Phase 10D — vérification locale du service Windows et de QUIC

Date : 3 novembre 2026. Périmètre : `windows/client` uniquement.
HEAD initial propre : `54849f6ad1ddd3cb6a91792e64d3ba0f607e6e42`.
Source finale compilée et testée : `eb95d6fb881a864b8bd870e05eeafcbce6d24f07`.
Le commit NDIS `c2fb6e6`, arrivé pendant ce travail partagé, appartient au chantier
parallèle ; aucune modification du pilote n'a été réalisée par cette sous-tâche.

## Corrections et tests

- `f55381d` : après consommation de KVL0, une première lecture QUIC terminée
  n'invalide plus KPH1. Avant ACK, les données anticipées restent refusées.
  Le test attend un nouvel échantillon KPH1 des **deux** directions après RX.
- `f55381d` : un worker qui perd KPH1 signale son arrêt et annule les pompes
  avant d'attendre son IOCTL bloqué. Le propriétaire peut révoquer le bail
  pendant que le worker conserve ses ressources jusqu'au drainage.
- `79c560a` : erreurs classées par lecture, validation, admission ou écriture ;
  compteurs de rejets et de trames locales sans écriture confirmée ; conservation
  de la première exception de worker et diagnostic du type, sans son message.
- `14f9a5a`, `eb95d6f` : propagation de cette première cause même lorsque la
  pompe sœur annulée termine avant le worker initial bloqué ; test imposant
  cet ordre. La première suite complète avait exposé cette course, corrigée
  avant la validation finale. Son journal est conservé.

Les deux premières régressions avaient échoué sur les sources initiales :
timeout d'attente de `Stopped` pendant TX bloqué, puis timeout d'attente de
KPH1 des deux directions après la première réception. Ce constat est issu
des sorties de l'exécution interactive ; les journaux complets conservés ici
couvrent les compilations finales, les suites finales et l'échec intermédiaire.

Fichiers de code : `Kermaria.Agent/PreparedFramePumpsLab.cs` et
`Kermaria.Agent/SessionOrchestratorLab.cs`. Tests :
`Kermaria.Client.Tests/Phase10DServiceLabTests.cs`, `ReadinessAckLabTests.cs`,
`ServiceIntegration03Tests.cs` et sélection des suites dans `Program.cs`.

## Audit du raccordement en source

Le chemin actif demande une activation explicite `LAB_ONLY` et
`KVPN_LAB_SESSION_ACTIVE_TRIAL=LAB_ONLY`. Le chemin normal sans cette option
reste fermé ; la sonde de présence refuse l'ACK et les données.

`RunServiceCoreAsync` exige le protocole de récupération, vérifie KVC1 puis
l'identité PnP/MAC/génération, et effectue KVB2/KBR0 sur le contrôle possédé.
QUIC exige TLS 1.3, ALPN 3, certificat client, nom du serveur, racine prévue,
révocation et admission KVP3. L'admission est comparée au profil pour
l'organisation, le hub, le port, le VLAN et la MAC ; le serveur authentifié
porte l'attestation de politique signée, sans vérification Ed25519 indépendante
ajoutée côté client.

KVA1/KVR0 établit ensuite le bail. KVE1/KVE0 fournit l'epoch ; deux workers
réservent KPR1 puis échantillonnent KPH1. KVL1 demande le commit et seul un
KVL0 de 80 octets vérifié sur le tuple exact libère les données. Les endpoints
TX_PULL/RX_PUSH empruntent le même contrôle ; identité, génération, session,
bail et ACK sont revérifiés autour des transferts. KVR1 suspend les transferts
jusqu'au nouveau KVR0. La fermeture conserve contrôle, bail, certificats et
transport jusqu'au drainage, avec quarantaine lorsque la révocation reste
ambiguë. L'annulation locale ne peut interrompre un IOCTL natif synchrone.

Cette chaîne décrit le code et ses tests. Elle n'observe aucune transition
NDIS `Connected` et n'en fabrique aucune.

## Vérifications locales conservées

`build-results.json` et quatre journaux `build-*.txt` : .NET SDK 10.0.403,
agent et tests en Debug/Release, `PlatformTarget=x64`, quatre codes 0,
zéro avertissement et zéro erreur. Aucun WDK/INF/SYS n'a été recompilé.
`binary-sha256.json` identifie les quatre DLL compilées avec leurs tailles.

`test-results.json` donne les commandes, horaires UTC et codes de sortie.
`tests-release-all.txt` : suite complète Release, code 0, 30 groupes `OK`.
`tests-debug-phase10d.txt` : suite ciblée `--phase10d-service` Debug, code 0.
Les tests couvrent notamment les
refus ACK/identité/MAC/VLAN/session, l'expiration, le renouvellement, les
fermetures concurrentes, la rétention, les erreurs TX/RX et les compteurs.
Les tests Windows locaux de named pipes/DACL et de chaîne de certificats
utilisent les API Windows réelles. Les IOCTL NDIS et les endpoints de données
restent des doublures ; aucun handshake QUIC n'est réalisé par ces suites.

`tests-release-all-attempt01-failed.txt` et `test-attempt01.json` conservent
l'échec intermédiaire sur `79c560a`, avant correction de la course de cause.

Pour reproduire depuis la racine, compiler chacun des deux projets avec
`dotnet build <projet.csproj> -c <Debug|Release> -p:PlatformTarget=x64`, puis :

```powershell
dotnet windows/client/Kermaria.Client.Tests/bin/Release/net10.0-windows/Kermaria.Client.Tests.dll
dotnet windows/client/Kermaria.Client.Tests/bin/Debug/net10.0-windows/Kermaria.Client.Tests.dll --phase10d-service
```

## Diagnostics et limites

Les traces de session passent par l'enveloppe JSON horodatée UTC du service.
Les événements de trames restent bornés à 256 et corrélés par SHA-256,
session, génération, epoch et numéro d'admission. `tx_errors`/`rx_errors`
comptent les arrêts de pompe de données hors annulation demandée ; les rejets
de validation constituent un sous-ensemble. `path_errors` couvre l'échec
du chemin de préparation ou de données. `*_incomplete_local` compte une
trame lue dont l'écriture n'a pas de complétion locale confirmée, y compris
en cas d'annulation. Une écriture peut déjà avoir eu un effet avant d'échouer.
Ces compteurs ne mesurent donc ni la perte distante ni la livraison Windows.
Le journal les marque explicitement `not_measured`.

Constat de l'opérateur, non revérifié par cette sous-tâche : SYS exact
`572a00b` chargé dans la VM LAB_ONLY ; service SCM absent ; lancement de
`service-lab.ps1` refusé par la politique d'exécution de l'invité. Aucun
contournement tenté. Le déblocage requiert une procédure administrative
autorisée, puis l'exécution réelle du service avec configuration, identités
et empreintes approuvées.

**La phase 10D n'est pas déclarée terminée.** Restent à prouver hors de cette
sous-tâche : IPC sur le SYS chargé, TX réellement produit par Windows,
RX_PUSH suivi d'une indication NDIS effective, durée de vie des buffers NDIS,
composition avec QUIC authentifié et transition de lien observée. Les essais
approfondis de phase 10E ne sont pas engagés. Aucun accès VM, déploiement,
installation SCM, changement de sécurité, accès aux identifiants ou changement
de production n'a été effectué ici. Les documents sous `docs` sont intacts
du fait de cette sous-tâche.
