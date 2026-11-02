# Intégration service Windows 03 — LAB_ONLY

**Actualisation du 3 novembre à 00:03 CET :** reprise depuis `6d3d7ce`, correction du cycle de vie QUIC et test de perte distante réelle détaillés en fin de rapport. Les résultats du 2 novembre ci-dessous sont conservés comme historique ; aucune nouvelle ouverture du datapath.

Le 2 novembre 2026, vérifications locales sur Windows avec SDK .NET `10.0.403` ; dernier relevé 23:31 CET. Base exacte `6a35d71406a9511b70accb9ae7cfca287fe1d1f4`, branche source `lab/p10-realdata-trial-01`. Nouveau worktree `C:\Users\zhounsah\Documents\Dev\p10-final-service-03`, créé avant toute édition sur `codex/p10-final-service-03`. Le SHA de livraison est celui du commit contenant ce rapport, à relever avec `git rev-parse HEAD`.

## Résultat et contrat conservé

Le client prépare la chaîne admission QUIC/KVP3 réelle → bail local → KVE1 → deux consommateurs bloqués → KVL1 → ACK → pompes. Le dernier passage **reste impossible avec le contrat noyau courant**. Le SCM conserve ses deux gardes fermées de capacité et de réconciliation, avant KVA1. Aucun ACK n'est inventé et aucun garde pilote n'est modifié. KVE1 reste une requête de 24 octets et KVE0 une réponse de 32 ; KVL1 reste exactement 72 octets. Aucun changement de protocole à coordonner avec A.

Changements sous `windows/client/**` :

- `AuthorizedSessionProfileLab` et configuration SCM : port virtuel KVP3 et VLAN explicitement provisionnés, sans défaut actif ; `PORT` est distinct du port UDP `REMOTE_PORT`. Un profil ancien sans port/VLAN reste utilisable par les anciens codecs de test, mais ne peut pas correspondre à une admission réelle.
- Admission : égalité stricte MAC PnP/profil/KVP3, port, VLAN, organisation, hub et identifiant de session serveur. L'instance et la génération de la réservation restent liées au transport et aux endpoints.
- Readiness : vérification supplémentaire de l'epoch, de la génération et de l'échéance du même bail après KVE1, avant KVL1 et après son retour ; contrôle de la liaison de l'endpoint pilote. Aucune donnée avant ACK. Succès IOCTL vide toujours refusé par `RequireAck`.
- Pompes préparées : mode access sans tag, MAC source TX exacte, destination RX unicast locale ; broadcast/multicast autorisés. Liaison session/génération contrôlée avant et après lecture ; admission temporelle revérifiée avant remise. Une direction défaillante déclenche la révocation et le drainage existants.
- Instrumentation du vrai parcours préparé : étapes `candidate` et `pumps_prepared`, puis ACK seulement si le contrat le permet un jour. Bilan `tx_pull`, `quic_write`, `quic_read`, `rx_push`, avec `delivery_remote=not_measured`, `rx_delivery_windows=not_measured`, `semantics=local_stage_completion`. Aucun nonce de bail, clé ou certificat privé dans les journaux.
- Durée de vie : un journal défaillant ne doit ni interrompre le drainage, ni masquer `ReadinessDrainPendingException`, qui permet au service de conserver ses certificats jusqu'à fermeture du transport. La propriété de session reste retenue pendant le nettoyage. Les quarantaines KVA1/KVX1 et la garde après redémarrage SCM sont conservées ; aucune reconnexion automatique n'est ajoutée.

## Commandes exécutées et résultats

| Vérification | Résultat |
|---|---|
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` | Code 0, zéro avertissement/erreur, y compris après le dernier correctif de journal |
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-03` | Code 0 sur les sources finales : admission, pompes, candidats périmés, absence d'ACK, perte de transport aux frontières IOCTL, quarantaine, renouvellement, arrêt et journal défaillant |
| `dotnet run --no-build --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release` | Code 0 : suite complète locale, sans SCM ni pilote |
| `python windows/client/Kermaria.Client.Tests/test-kvl1-cross-contract.py` | Code 0 : vecteur .NET de 72 octets accepté par le parseur C extrait de la base exacte, flags/réservés incorrects refusés ; stubs seulement |
| `dotnet build lab/interop/Interop.csproj -c Release` | Code 0, zéro avertissement/erreur ; sources partagées compatibles |
| `dotnet build windows/client/adversarial_session_tests/adversarial_session_tests.csproj -c Release` | Code 0, zéro avertissement/erreur |
| `dotnet run --no-build --project windows/client/adversarial_session_tests/adversarial_session_tests.csproj -c Release` | Code 0 : exclusivité et arrêt concurrent simulés |
| `& windows/client/Kermaria.Client.Tests/test-service-config.ps1` | Code 0 : inspection statique, service nouveau et manuel, aucune reprise automatique ; aucun appel SCM |
| `python windows/client/Kermaria.Client.Tests/test-service-real-local-03.py C:/Users/zhounsah/AppData/Local/Temp/kvp-p10-split-cdp-target/release/kvp-server-lab.exe` | Code 0, deux scénarios locaux décrits ci-dessous, rejoués après le dernier correctif de journal |
| `git diff --check` | Code 0 |

Le parseur C de la base exacte a SHA-256 `F1C057885C14DB6C1D5FBCB5ACD6BBAF1D12402A1918ECB59EFF3CDF74EE9180`. Aucun fichier pilote du worktree n'est compilé ou édité par ce banc : les fichiers extraits et les stubs sont temporaires.

## Preuve QUIC locale réelle, contrôle pilote simulé

Le banc neuf `test-service-real-local-03.py` réutilise la génération de fixtures du dépôt. Il lance exclusivement sur loopback un serveur Rust et une CRL HTTP ; la politique Ed25519, les certificats et les clés sont neufs, dans un répertoire temporaire protégé. Le serveur vérifie aussi la CRL client. Le client utilise `QuicTransportLab.ConnectV3Async`, `VerifyRealAdmission`, `RunRealFramesAsync`, `DriverControlLab` et `SessionLeaseProtocolLab` réels ; seul `IDriverControlIoLab` est une doublure. Les gardes de capacité/réconciliation sont injectées uniquement dans le banc, afin d'atteindre le refus KVL1 ; le point d'entrée SCM ne dispose d'aucune option pour les lever.

Serveur Rust **préexistant**, non reconstruit dans cette intervention : SHA-256 `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65`. Sa provenance historique est décrite dans `lab/evidence/phase10-split-cdp/integration-2c8d391.md` ; son réemploi ne constitue pas une compilation serveur depuis notre commit. Le banc exige un événement Rust `session_open`, port 1, et une consultation CRL Windows.

Dernier passage réussi :

| Scénario | Session KVP3 du serveur | Résultat |
|---|---|---|
| Refus KVL1 simulant le noyau courant | `D8B9DDCDF45909C54F232D1AE222E885` | TLS 1.3/mTLS/KVP3 réels ; MAC `7E403CAF228E`, port 1 et VLAN 10 ; KVE1/KVE0 du même bail ; KVL1 72 avec l'identifiant serveur ; deux KVX1 et fermeture complète sur doubles ; zéro TX/RX |
| Succès IOCTL sans ACK | `7DF8F83B218F8E99A4A97D2402247B0A` | Même parcours ; `NotSupportedException` attendue après retour vide ; aucune libération des pompes, deux KVX1 et fermeture complète sur doubles ; zéro TX/RX |

Dans chaque scénario, un port ou VLAN local incorrect est refusé sur l'admission réelle avant usage du bail. Les sorties observées contiennent `stage=candidate`, `stage=pumps_prepared`, aucun `stage=acknowledged`, puis `tx_pull=0 quic_write=0 quic_read=0 rx_push=0 delivery_remote=not_measured`. Les connexions .NET sont disposées, les clés CNG temporaires supprimées, les processus serveurs locaux arrêtés, la CRL locale fermée et les fichiers privés temporaires supprimés. Aucun certificat n'est importé dans un magasin de certificats par ce banc.

Empreintes locales après la compilation finale, binaires ignorés par Git :

- `Kermaria.Agent.dll` : `CCEAFBA49D047D668B1FB4CABFC78971B93D935C150D687813612BF16A466D08`.
- `Kermaria.Client.Tests.dll` : `51BF4C4583E7550DC46C37A185DE7D66BF594B442E0BBA945BAECF63F28B8D92`.

## Limites et frontière de livraison

**Compilé :** agent .NET, tests client, projets consommateurs Interop et adverses. **Testé :** codecs, invariants de profil, pompes avec doubles, candidats périmés, ordre de préparation/refus, renouvellement/révocation, quarantaine et rétention ; vrai QUIC/mTLS/KVP3 Rust en loopback jusqu'au refus KVL1. **Prototype fermé :** raccordement des pompes au contrôle pilote. **Non validé :** ACK noyau sûr, admission NDIS, datapath Windows, livraison distante des trames, arrêt/Pause/Halt sous noyau réel, SCM installé et reconnexion automatique.

Le VLAN et les ACL restent des contraintes de la politique serveur ; KVL1 et KVK1 n'embarquent pas de nouveaux champs port/VLAN. La comparaison côté service n'est pas une vérification indépendante Ed25519 dans le client ni une preuve cryptographique pour le noyau. Un instantané KVE0 ne prolonge pas le bail et n'autorise aucun effet.

La campagne synthétique inter-VM validée n'a pas été relancée. Aucune VM n'a été contactée, aucun pilote signé/installé/chargé, aucune route, interface, protection Windows ou ressource HOME.BZH modifiée. Aucun fichier `windows/driver/**` ni `docs/ETAT_IMPLEMENTATION.md` modifié. Les seuls fichiers changés sont sous `windows/client/**` et ce rapport neuf.

`main` est resté à `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`, avec ses trois éléments RX non suivis présents au début et à la fin ; la branche source est restée à `6a35d71406a9511b70accb9ae7cfca287fe1d1f4`. Aucun commit n'y est ajouté.

**Prochain blocage précis :** un ACK de readiness noyau versionné et sûr, lié atomiquement à la session/epoch/bail et à son invalidation/drainage. Tant que ce contrat n'existe pas et n'est pas qualifié, conserver le SCM et les données DATA_TRIAL fermés.

## Reprise B du 3 novembre 2026 — cycle de vie après perte QUIC

Base de cette livraison : `6d3d7ce03064f58dbafa10711ff9065e9191b02e`, même branche et même worktree. Dernières vérifications à 00:03 CET, avant l'échéance du 3 novembre à 09:00 Paris. Aucun contrat A nouveau n'a été intégré. La reconnexion automatique demeure **fermée** : ni KVX1 seul ni une fermeture de transport ne remplacent la recovery fence noyau exigée par le vrai point d'entrée SCM.

### Défaut corrigé

Au départ, `QuicTransportLab.DisposeAsync` mettait `closing=1`, puis attendait la fermeture native. Tout autre appel retournait immédiatement si `closing` était déjà défini. Un appel de l'orchestrateur pouvait donc observer une fausse fin de fermeture, libérer sa garde et ses certificats pendant que le premier appel travaillait encore. Les erreurs de lecture/écriture attendaient en outre cette fermeture avant de remonter, retardant la demande de révocation du propriétaire.

`QuicFrameLifetimeLab`, utilisé par le vrai transport et défini dans le même fichier partagé, possède désormais les deux directions et une tâche de fermeture unique publiée avant toute action réentrante. Les appels concurrents/rejoués rejoignent cette même tâche, avec le même résultat ou la même erreur. La fermeture annule les lectures/écritures, tente connexion et flux même en cas d'erreur, puis attend les continuations de trames avant d'être terminée. Une opération qui renvoie une trame malgré l'annulation est refusée après son retour. Une erreur de trame scelle le codec et annule la direction opposée sans démarrer/attendre la fermeture native : l'orchestrateur peut demander KVX1 et demeure responsable de la fermeture finale. La tentative de connexion partiellement échouée tente aussi la fermeture du flux si celle de la connexion lève une exception.

Cette modification ne touche ni le wire format, ni le bail, ni la récupération noyau. Elle rend la fin du transport observable correctement par les gardes et mécanismes de rétention existants. Après résultat ambigu de fermeture, la quarantaine existante interdit une nouvelle tentative ; le retour d'une fermeture en erreur ne prouve pas que toutes les ressources natives ont été libérées.

### Preuves nouvelles, ciblées

| Commande | Résultat |
|---|---|
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-transport-lifetime` | Code 0, compilation sans avertissement/erreur ; nouveaux cas de cycle de vie ci-dessous |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` | Code 0, zéro avertissement/erreur, sources finales |
| `dotnet build lab/interop/Interop.csproj -c Release` | Code 0, zéro avertissement/erreur, compatibilité du fichier partagé |
| `python windows/client/Kermaria.Client.Tests/test-service-real-local-03.py C:/Users/zhounsah/AppData/Local/Temp/kvp-p10-split-cdp-target/release/kvp-server-lab.exe --loss-only` | Code 0 sur sources finales ; perte QUIC réellement provoquée côté Rust, CRL consultée, aucune annulation locale utilisée comme preuve |
| `git diff --check` et diff des fichiers exclus contre `6d3d7ce` | Codes 0 ; aucun changement pilote/contrat A/état global |

Les nouveaux tests déterministes utilisent le même composant de cycle de vie que le transport réel et des fermetures natives doublées :

- erreur de lecture immédiatement observable et annulation de l'écriture opposée ; aucune fermeture native engagée par l'erreur avant la reprise en main du propriétaire ;
- plusieurs `DisposeAsync` partagent exactement la même tâche et ne finissent pas avant une continuation de lecture non coopérative ; la trame retournée tardivement est refusée ;
- fermeture commencée par un autre appelant, puis nettoyage de l'orchestrateur : KVX1 confirmé sur double, certificat de test retenu et nouvelle propriété refusée pendant le blocage ;
- après fermeture réussie, propriété libérée seulement à la fin réelle ; après échec des deux fermetures natives, erreurs communes conservées, tentative du flux vérifiée et quarantaine `cleanup_failed` ; certificat retenu jusqu'au retour du nettoyage.

Le scénario `--loss-only` réutilise le banc existant sans rejouer ses cas KVL1 antérieurs. Une politique éphémère Ed25519 valide expire huit secondes après sa création. Une vraie session mTLS/KVP3 est admise sur `127.0.0.1`, puis le serveur Rust journalise `policy_expired` et ferme la session. L'orchestrateur reçoit une **`QuicException` avant son timeout local**, confirme **un KVX1 sur double**, termine le drainage et la fermeture partagée. Aucun KVE1/KVL1 ni TX_PULL/RX_PUSH : le test n'injecte pas d'ACK. Une nouvelle tentative, avec le même propriétaire maintenant libéré mais la recovery fence noyau actuelle, est refusée avant toute nouvelle connexion réseau.

Sortie observée :

```text
PASS perte QUIC réelle par expiration politique Rust, erreur=QuicException, KVX1=1 simulé, drainage/Dispose partagés terminés, TX/RX=0, reconnexion refusée avant réseau par recovery fence
PASS loss: politique Ed25519 admise côté Rust, CRL consultée, processus et sockets locaux fermés
```

Serveur réutilisé, sans nouvelle compilation : SHA-256 `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65`. DLL finales : Agent `F5264B8ABBAC46762D2C8D111DA85690461DBF108DB1BD5F42DD8C731F8F0471`, tests `AD2F7D9AEB7121029D1D825E04AE69D96E92661D0BF1725ADEF4EC262A73EF90`. Les binaires restent hors Git. Aucun certificat importé en magasin ; clés CNG et fichiers privés temporaires nettoyés par le banc.

### Portée et limites de cette reprise

La correction de cycle de vie est compilée et testée dans le composant employé par le vrai service. Le transport distant et son expiration ont été réellement exercés sur loopback. KVX1, identité PnP et bail restent simulés ; aucun drainage noyau ni cycle SCM installé n'est revendiqué. La suite complète et les anciens cas d'admission n'ont pas été relancés dans cette reprise : priorité aux tests nouveaux et ciblés. La campagne inter-VM n'a pas été relancée.

`DriverControlLab.cs`, `ReadinessContractLab.cs`, `windows/driver/**` et `docs/ETAT_IMPLEMENTATION.md` sont inchangés depuis `6d3d7ce`. Aucun accès VM, signature, installation ou mutation réseau. `main` reste à `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`. Aucun commit de la branche d'intégration d'A n'est fusionné ou réécrit.

Le prochain blocage reste le contrat noyau d'ACK/readiness et de recovery fence sûr. Aucune boucle de reconnexion automatique n'est livrée sur la seule foi des tests de doubles ou de la fin d'une connexion QUIC.
