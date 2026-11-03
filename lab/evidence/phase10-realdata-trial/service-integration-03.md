# Intégration service Windows 03 — LAB_ONLY

**Actualisation du 3 novembre à 03:16 CET :** la dernière reprise borne le recovery fence après crash SCM : refus explicite avant ouverture du contrôle en l'absence de protocole de récupération, sans mécanisme durable inventé. La préparation KVL0 précédente reste fermée au runtime. Les résultats antérieurs sont conservés ; la dernière section donne le diagnostic et les seules vérifications nouvelles.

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

## Reprise ciblée ACK et deux pompes — 3 novembre, 00:18 CET

Travail dans le même worktree service distinct, depuis `b778b36700d77de2f44cf702d160e6c9f7b5ade1`. Comparaison en lecture seule au commit intégré `e612bc065cb28b453210113eb3d02d30ddd296f3` : sources `windows/client/**` identiques à notre point de départ ; `b778b36` y est intégré sous `69b1d8c`. Aucun rebase, merge ou changement des sources pilote de ce worktree. Cette livraison est un nouveau commit client autonome à reprendre sur la branche intégrée.

### Contrat réellement disponible

Lecture de `e612bc0:windows/driver/kvp_control_device_lab.c`, `kvp_readiness_contract_trial_lab.h`, `DATA-TRIAL-READINESS-LAB.md` et du jalon courant de `docs/REPRISE_AGENT_PHASE10.md` :

- KVL1 conserve 72 octets, version 1, sortie de capacité zéro, `Information=0` ; une syntaxe valide ne produit aucun succès d'admission et reste `STATUS_ACCESS_DENIED`.
- KVE1 24 → KVE0 32 expose epoch/génération/deadline, périssables immédiatement après observation. Ce n'est pas un ACK et l'ID KVP3 n'est pas authentifié par ce seul contrat noyau.
- Aucun ACK de succès versionné, capacité négociable associée ou recovery fence de reprise n'est défini dans les sources examinées. Les gardes TX/RX et `Admit` restent fermées.

**Conséquence appliquée :** pas de parser d'ACK inventé, aucune nouvelle version supposée, aucun changement de `DriverControlLab.cs` ou `ReadinessContractLab.cs`. Leur refus actuel des réponses vides et inconnues demeure. Le SCM n'obtient aucune voie d'ouverture.

### Code utile livré pour les deux pompes

Le raccordement préparé existe déjà : `RunRealFramesAsync` exige le vrai `QuicTransportLab` et son admission KVP3 authentifiée ; `RunReadinessFramesAsync` prépare TX pilote → QUIC et RX QUIC → pilote sur la même liaison et le même bail, puis attend l'admission. La préparation de délégués n'atteste pas une consommation continue et ne remplace pas un ACK sûr. Il n'est pas possible de valider un transfert réel entre ces deux pompes et NDIS avec le contrat actuel.

Le prérequis de durée de vie manquant côté endpoint est maintenant corrigé : `DriverFrameEndpointLab.DisposeAsync` ne se contente plus de marquer `closed` et de retourner pendant un IOCTL en cours. Les deux directions retiennent chacune leur opération jusqu'au retour ; la fermeture partage une tâche unique, interdit les nouvelles entrées et attend toutes les opérations engagées. Le polling vide est annulé. TX et RX peuvent être simultanés sur le même handle, avec refus d'un deuxième appel de la même direction. Les retours tardifs sont contrôlés avant remise de trame ou succès local. L'endpoint ne possède pas le handle et ne le ferme pas : son propriétaire peut attendre ce drainage sans qu'un enfant ferme le contrôle commun.

**Limite d'effet :** si RX_PUSH a déjà mis une trame en traitement noyau avant le retour tardif, l'annulation locale ne retire pas cette trame. Elle empêche d'en annoncer une réussite tardive, sans prouver son annulation ni sa livraison. KVX1 et le rundown noyau demeurent indispensables.

### Vérifications ciblées exécutées

| Commande | Résultat |
|---|---|
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ipc-lifetime` | Code 0 : nouveaux tests de durée de vie d'endpoint, régression de l'endpoint existant et parcours readiness négatifs affectés ; compilation sans avertissement/erreur |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` | Code 0, zéro avertissement/erreur |
| `dotnet build lab/interop/Interop.csproj -c Release` | Code 0, zéro avertissement/erreur ; consommateur des sources partagées |
| `python windows/client/Kermaria.Client.Tests/test-service-real-local-03.py C:/Users/zhounsah/AppData/Local/Temp/kvp-p10-split-cdp-target/release/kvp-server-lab.exe --no-ack-only` | Code 0 : vraie admission QUIC/mTLS/KVP3 Rust ; succès KVL1 simulé sans ACK refusé ; zéro donnée et nettoyage terminé |
| `git diff --check` ; diff des fichiers exclus contre `b778b36` | Codes 0 |

Les nouveaux tests bloquent réellement les méthodes de l'endpoint sur des IOCTL doublés TX et RX en parallèle. Ils vérifient qu'aucun doublon de direction ne rejoint le contrôle, que le retour de TX seul ne libère pas RX, que deux appels de fermeture attendent la même tâche, que les succès tardifs ne sont pas transmis, que le handle emprunté n'est pas fermé, et qu'un refus IOCTL ne laisse aucune opération retenue. Le cas RX modélise explicitement une mise en traitement déjà appliquée avant annulation. Ce sont des tests .NET avec doubles, pas des appels noyau.

Le seul scénario QUIC rejoué pour ce changement est `--no-ack-only` ; les autres campagnes ne sont pas relancées. Session serveur observée `7D89BBFFFB7624B3624E1A438BAD728E`, génération locale simulée 5, epoch simulé 9. Sortie : `stage=candidate`, `stage=pumps_prepared`, aucun `stage=acknowledged`, `tx_pull=0 quic_write=0 quic_read=0 rx_push=0 delivery_remote=not_measured`. Deux KVX1 sur double et fermeture complète. Serveur préexistant de SHA-256 `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65` ; aucune compilation serveur ni validation NDIS nouvelle.

DLL finales locales : Agent `637C3AD41CE5F309D9C6274A451D38D694F6CDDAD1B6067022D9154FD20F0EF7` ; tests `680CD79AAC2C56FF7982F3076BB61B32D07396D7FEADA9E7016E44CF85E8A651`. Binaires ignorés par Git.

### Prérequis précis avant ACK positif et reprise SCM

Cette liste décrit les garanties nécessaires ; elle **ne propose pas de wire format** ni une nouvelle autorité cliente.

1. **Négociation noyau explicite :** version, capacité reconnue, codes/accès IOCTL, tailles exactes, champs réservés et sémantique des erreurs. Succès vide, version inconnue, réponse tronquée, erreur/timeout et réponse ambiguë doivent rester fermés.
2. **ACK lié à la transaction réelle :** même handle authentifié, instance/LUID/génération PnP, epoch de disponibilité, bail courant et admission KVP3. L'expiration acceptée doit être celle du bail noyau. Il faut définir quels champs sont effectivement vérifiés, qui fait confiance au service et comment tout ACK tardif/périmé est refusé. Un simple écho de champs utilisateur n'est pas une preuve.
3. **Admission et invalidation atomiques :** réserver les ressources et consommateurs TX/RX avec le propriétaire de lien, sans effet avant validation ; invalider cette même transaction sur perte QUIC, arrêt de pompe, expiration, KVX1, CLEANUP, Pause/Halt/retrait. L'ordre d'indication et le drainage des effets déjà engagés doivent être spécifiés et qualifiés. Aucun booléen de préparation ou test sur doubles ne garantit ces effets Windows.
4. **Recovery fence faisant autorité après redémarrage du service :** réconcilier ou révoquer l'ancien propriétaire et sa génération, empêcher une nouvelle admission pendant cette opération, puis confirmer le drainage des anciens IOCTL, files, indications et références. La réponse doit être liée au propriétaire exact et ne pas être un instantané réutilisable après libération de l'exclusion. Un KVX1 sur une autre session ne suffit pas.
5. **Redémarrage Windows et absence de preuve durable :** `SessionOwnershipGuardLab` n'est que statique en mémoire ; il disparaît avec le processus. Le client ne possède ni preuve persistante protégée contre rejeu/rollback ni requête noyau de récupération valable pour un nouveau processus/boot. KVI2/KVE0, l'écoulement d'un TTL utilisateur et un éventuel fichier « arrêt propre » ne prouvent pas le drainage. Il faut définir l'autorité d'une incarnation noyau et la stratégie de récupération durable ou de réconciliation après crash ; aucune n'est simulée ici.

Aujourd'hui `UnavailableKernelReadinessGateLab` et `UnavailableKernelRecoveryFenceLab` refusent ces étapes. Cette fermeture est conservée, y compris après un arrêt local apparemment propre. Aucun journal local nouveau n'est présenté comme une preuve durable.

Périmètre : uniquement `windows/client/**` et ce rapport. Aucun fichier pilote, `DriverControlLab.cs`, `ReadinessContractLab.cs` ou `docs/ETAT_IMPLEMENTATION.md` modifié. Aucun accès VM, signature, installation, chargement de pilote ni production. `main` demeure à `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa` ; aucune branche d'intégration n'est modifiée.

## Préparation du gate ACK cible KVL0 — 3 novembre, 02:03 CET

Base client : `fe8ca29f293aaae056fa88946fe9eb4fd4b0600e`, même worktree et branche de service distincts. Contrat lu directement au commit noyau `dc0de1e69e95fc8dc6d0f27abf6ba6440fd468bf` : `windows/driver/KVL1-ACK-RESERVATION-LAB.md`, header du parseur et dispatch KVL1. Aucun commit pilote n'est fusionné dans ce worktree et aucun fichier pilote n'est modifié.

### Contrat cible préparé, runtime toujours fermé

Le document décrit maintenant un ACK cible KVL0 version 1 de **80 octets** : header/réservés à 0..7, LUID à 8, génération à 16, epoch à 24, nonce à 32, session KVP3 à 48, deadline à 64, numéro d'admission non nul à 72. Les entiers sont little-endian. KVL1 conserve son entrée de 72 octets et KVE1/KVE0 reste 24→32.

Le même document précise que cet ACK n'est ni annoncé par une capacité ni émis. Le dispatch de `dc0de1e` exige toujours une sortie KVL1 de taille zéro et refuse l'admission. Un tampon de sortie de 80 octets y est invalide. **Aucune voie active de négociation ne peut donc être implémentée depuis ce seul contrat cible.**

Le nouveau `ReadinessAckLab` est un décodeur strict du layout cible, pas une autorisation. Le vrai `DriverControlLab.SubmitReadiness` conserve son appel actuel à sortie nulle et son refus de réponse sans profil négocié ; même un vecteur KVL0 parfaitement formé est refusé par cette porte réelle. `UnavailableKernelReadinessGateLab` et `UnavailableKernelRecoveryFenceLab` restent utilisées par le point d'entrée SCM, sans option de remplacement. Aucune demande réelle de sortie 80 octets, aucun capability bit supposé et aucun nouveau code IOCTL.

### Préparation du parcours service

- `IReadinessSessionControlLab.Admit` renvoie maintenant un ACK typé ; un simple retour `void` ne peut plus libérer les pompes. Le fournisseur réel refuse toujours cette étape, tandis que seul le double de test implémente le profil cible 72→80.
- Le parcours réel reste `RunAsync` → vérification du vrai transport QUIC/KVP3 et du profil → `RunRealFramesAsync` → préparation des deux consommateurs. Cette entrée exige le `QuicTransportLab` réel, l'admission serveur et la liaison session/génération/MAC avant d'atteindre la readiness. Les tests positifs de gate ci-dessous doublent le transport ; ils ne sont pas une preuve d'admission réelle ni d'ACK noyau réel.
- Après KVE0 et préparation des deux tâches, la consommation de l'ACK vérifie longueur retournée exacte, magic/version/réservés, **LUID/génération/epoch/nonce/session/deadline et numéro**. La deadline doit correspondre au bail courant, et non seulement à une valeur non nulle.
- `SessionLeaseProtocolLab` fixe le numéro, la session et l'epoch à la première acceptation du bail. Le même tuple peut être répété ; un numéro différent, une autre session, un autre epoch, une autre génération ou le nonce d'un autre bail est refusé. Le numéro initial est seulement vérifié non nul : sa non-réutilisation globale par instance reste une garantie noyau, pas une preuve persistante ajoutée au client.
- Le contrôle possède un objet IO immuable qui contient le handle natif. L'endpoint doit référencer exactement ce même objet, encore ouvert ; l'identité de binding seule ne suffit plus. Ce contrôle conserve le même handle/FILE_OBJECT pour KVE1, KVL1 et les données. Un endpoint d'un autre contrôle, même avec des identifiants égaux, est refusé avant admission.
- Les deux pompes restent bloquées tant que l'ACK n'est pas recoupé avec le bail actif et que transport, tâches préparées et contrôle n'ont pas été revérifiés. Leurs délégués contrôlent ensuite l'admission locale avant lecture et avant remise. L'ACK rendu tardivement après perte QUIC ou révocation ne réactive rien. La révocation/drainage existants restent propriétaires de la fermeture.
- L'ACK possède ses octets ; les buffers contenant le nonce sont effacés après drainage, y compris lorsqu'une réponse arrive après l'erreur initiale. Les journaux n'ajoutent que le numéro d'admission, sans nonce et sans annoncer Connected ou livraison distante.

### Tests ciblés exécutés

| Commande | Résultat |
|---|---|
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ack-target` | Code 0 sur les sources finales : nouveaux tests ACK/lease/gate, contrats existants, parcours readiness négatifs et quarantaine ; zéro avertissement/erreur de compilation |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` | Code 0, zéro avertissement/erreur |
| `dotnet build lab/interop/Interop.csproj -c Release` | Code 0, zéro avertissement/erreur |
| `dotnet build lab/interop/phase10-client/Phase10Client.csproj -c Release` | Code 0, zéro avertissement/erreur ; compatibilité des sources partagées, pas de publication |
| `python windows/client/Kermaria.Client.Tests/test-service-real-local-03.py C:/Users/zhounsah/AppData/Local/Temp/kvp-p10-split-cdp-target/release/kvp-server-lab.exe --no-ack-only` | Code 0 : authentification QUIC/mTLS/KVP3 réelle contre le Rust local préexistant ; succès KVL1 vide sur double refusé, zéro TX/RX et deux KVX1 sur double |
| `git diff --check` et diff des chemins interdits contre `fe8ca29` | Codes 0 |

Nouveaux cas : compte retourné incorrect ; tailles 0/72/79/81 ; magic/version/réservés ; sélecteurs, nonce et session altérés ; deadline différente ; numéro nul ou différent ; répétition exacte ; copie propre des octets ; ACK d'un autre bail ; génération/hub/session/epoch différents ; révocation ; renouvellement en cours et deadline renouvelée.

Le banc de gate à **pilote et QUIC doublés** vérifie cinq parcours :

1. ACK cible valide après `pumps_prepared`, puis une trame de chaque direction à travers les vrais délégués de pompe et l'endpoint IOCTL doublé ; annulation, KVX1 et drainage.
2. Mauvaise deadline : aucun ACK consommé et aucune donnée.
3. Autre objet de contrôle : refus avant KVL1, aucune donnée.
4. Bail révoqué pendant le retour ACK : aucun effet de réponse tardive.
5. Perte QUIC observée puis début de KVX1 avant retour ACK : réponse tardive drainée, aucune réouverture. Le test synchronise l'observation de la perte ; la seule mise en file d'un EOF n'est pas prise comme preuve.

Aucun de ces ACK positifs ne provient du noyau. Le test QUIC réel est uniquement négatif : session `5386E5077A5A15DE1034418548B10CC0`, `stage=candidate`, `stage=pumps_prepared`, pas de `stage=acknowledged`, compteurs locaux tous à zéro et `delivery_remote=not_measured`. Le serveur réutilisé garde SHA-256 `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65`. La campagne inter-VM n'a pas été relancée.

DLL finales, hors Git : Agent `ECBDB685FA36F5283723F4362D52BD87B9E7C677A2490A2925ED592AA16FB8C6` ; tests `B1A2C1A45740FE68D8679AF18BAC38F89A78582B615D346B581E030A55AB7B17`.

### Écarts conservés explicitement

**Capacité et commit noyau manquants :** le layout cible ne suffit pas à ouvrir le client. Il manque l'annonce versionnée et le handler qui émet cet ACK après un vrai commit commun aux producteurs, à la session, au bail et au propriétaire. La vérification d'une réponse côté client ne résout pas l'invalidation atomique, les références d'effet, Pause/Halt ou les garanties de délai du timer noyau.

**Renouvellement conservateur :** le gate préparé ferme la remise de données si le bail passe en renouvellement ou si sa deadline change. Il ne prolonge pas silencieusement la validité de l'ACK initial. La transition cliente vers la nouvelle deadline, liée au même numéro/epoch et au commit KVR1 du propriétaire, doit être négociée et intégrée avant activation. La source noyau `dc0de1e` prépare un renouvellement conjoint ; cela ne constitue pas un profil actif négocié par le client.

**Fraîcheur et reprise :** comparer la deadline numérique ne lit pas l'horloge d'interruption noyau. Le client continue de surveiller l'expiration de l'admission distante ; le noyau doit faire autorité sur l'expiration du bail et la réservation au moment de chaque effet. La clôture d'une ancienne admission avant retour d'ACK reste à imposer côté noyau. La garde de propriété cliente est en mémoire seulement ; aucune preuve durable ni recovery fence de redémarrage n'est ajoutée. Une nouvelle session requiert toujours révocation/drainage et nouveau contrôle/bail, sans réemploi d'un ancien KVK1.

Périmètre de ce commit : sources service et tests sous `windows/client/**`, plus cette preuve existante. Aucun fichier pilote, documentation globale, README, VM, SCM, signature, installation, chargement ou ressource de production modifié/exécuté. `main` demeure à `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`. Aucun runtime NDIS ni tunnel revendiqué.

## Recovery fence critique après crash SCM — 3 novembre, 03:16 CET

Reprise bornée depuis `72f59e9d15bd68eb48a83b694f5b5af0a38b1efc`, intégré ailleurs sous `5fa5f225a0b76440774789d8fc30f80dd0fbf72d`. Les sources client de ces deux commits ont été comparées : identiques. Aucun merge, aucun changement de pilote ou documentation générale dans ce worktree.

### Conclusion de sûreté

**Une reprise positive sûre ne peut pas être déduite des primitives actuelles.** Après un arrêt brutal du processus, sa garde statique en mémoire a disparu. Il faut considérer l'ancien propriétaire noyau, les effets déjà admis et leur drainage comme inconnus tant qu'une primitive noyau faisant autorité ne les a pas réconciliés. Cela ne signifie pas que le pilote conserve systématiquement son admission après crash : le comportement actif n'est pas qualifié ici et un retour CLEANUP ne constitue pas le nouvel ACK de récupération requis.

Ni KVI2, ni KVE0, ni le layout cible KVL0 ne fournit cette preuve. KVE0 exige déjà le nonce et le fichier liés à la session ; un nouveau processus ne possède pas automatiquement ces identifiants. KVL0 ne constitue qu'une attestation de commit périssable de sa propre admission. Un KVX1 sur le nouveau fichier/bail ne prouve pas la clôture d'un autre ancien propriétaire. Un numéro de génération PnP identique, différent, ou un handle de requête fermé ne confirme pas le drainage des effets de l'ancienne session.

### Correction locale limitée : refus avant tout contrôle

Le point d'entrée réel `SessionOrchestratorLab.RunAsync` passe maintenant par `RunServiceCoreAsync`, où le recovery fence est un paramètre **obligatoire**, sans défaut permissif. La méthode exige `RequireProtocol()` avant d'invoquer la fabrique d'ouverture de contrôle, d'entrer dans l'orchestration ou d'établir QUIC. Il s'agit de la présence d'une implémentation de protocole de récupération, **pas** d'une négociation de capacité ni d'un constat noyau propre. Le fournisseur réel `UnavailableKernelRecoveryFenceLab` refuse cette étape.

La barrière est indépendante de la readiness : rendre l'ACK de readiness disponible à l'avenir ne suffit pas à ouvrir l'entrée service. Aucun IOCTL compensatoire ou tentative KVX1 n'est envoyé pour une ancienne session inconnue. Le refus structuré `service_startup_blocked reason=recovery_protocol_unconfirmed` ne contient aucun secret et une erreur de journal ne masque pas le refus. Si le profil de récupération était implémenté, `RequireReconciled(identity)` resterait obligatoire après identification et avant BIND, QUIC et KVA1. Cette vérification ne doit pas être remplacée par la seule présence du profil.

`RunCoreAsync` demeure le banc interne de modèle/interop, qui permet volontairement des doubles ; il ne constitue pas l'entrée SCM. Le chemin concret `RunAsync` n'omet aucune barrière de récupération. Aucun fichier « arrêt propre », verrou interprocessus présenté comme durable, journal de reprise ou drapeau persistant n'est ajouté.

### Primitives noyau requises avant une reprise positive

1. **Récupération authentifiée d'une instance** depuis un nouveau processus/FILE_OBJECT, sans faire passer un nouveau bail pour l'ancien. Le noyau doit identifier lui-même le propriétaire exact à clôturer, ou fournir un moyen autorisé de l'adresser sans le nonce volatil perdu ; le SID effectif reste à vérifier à chaque opération.
2. **Fencing exclusif avant drainage** : fermer les nouvelles réservations de l'ancien tuple et empêcher admission/renouvellement/remplacement concurrents pendant la récupération. La révocation doit couvrir le propriétaire commun, les files et producteurs TX/RX, les indications et références déjà en cours, sans attendre une pile réentrante qui s'attend elle-même.
3. **Accusé de drainage faisant autorité**, versionné, lié à l'instance, à son incarnation noyau/génération et à une récupération exacte. Succès seulement après fin des effets, rundown et état final requis ; BUSY/erreur/timeout ou résultat partiel restent des refus. Un instantané de compteurs n'est pas ce jeton.
4. **Réservation valable jusqu'à la nouvelle attribution** : le jeton/exclusion de récupération doit rester lié au nouveau fichier et être consommé ou revalidé atomiquement au nouveau BIND/KVA1/KVL1. Une méthode `RequireReconciled(identity)` retournant `void` puis un BIND séparé laisse un intervalle de concurrence ; cette interface actuelle est donc elle aussi insuffisante pour annoncer une future récupération positive.
5. **Incarnations et rejeu** : définir ce qui change et ce qui reste vérifiable après redémarrage du service, retrait/rechargement du pilote et redémarrage Windows. La non-réutilisation d'un numéro dans une instance ne fournit pas à elle seule une identité durable entre incarnations. Un fichier local, l'ancien PID, un mutex abandonné ou l'écoulement d'un TTL utilisateur ne prouve pas le drainage noyau. La stratégie peut s'appuyer sur une réconciliation noyau faisant autorité ; aucune preuve durable cliente n'est actuellement disponible ni fabriquée.

Ce sont des garanties manquantes à spécifier avec le noyau, **pas un nouveau wire format proposé dans ce commit**. Le contrat `KVL1-ACK-RESERVATION-LAB.md` lu à `5fa5f22` exige déjà nouveau fichier/bail après révocation/drainage et précise que CLEANUP n'est pas un ACK de lien drainé ; il ne définit pas cette opération de récupération positive.

### Vérifications nouvelles uniquement

| Commande | Résultat |
|---|---|
| `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-recovery` | Code 0 : façade service et refus concret `RunAsync`, sans ouverture de contrôle/réseau/SCM ; compilation sans avertissement/erreur |
| `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` | Code 0, zéro avertissement/erreur |
| `dotnet build lab/interop/Interop.csproj -c Release` | Code 0, zéro avertissement/erreur ; compatibilité du banc interne conservée |
| `git diff --check` et diff des chemins exclus contre `72f59e9` | Codes 0 |

Les tests injectent une readiness disponible et un état noyau **doublé** où l'ancienne admission reste active à travers deux nouveaux appels de démarrage. Sans protocole de recovery, aucune fabrique de contrôle n'est appelée, aucun query/BIND/KVA1/KVX1/QUIC n'a lieu et le modèle reste inchangé, y compris si le journal échoue. Un autre double n'implémente que la syntaxe du profil : l'échec de réconciliation après KVI2 interdit encore BIND/QUIC/KVA1, pour génération PnP inchangée puis différente ; fermer la poignée de query ne modifie pas l'ancien état. Un recovery fence nul et une demande annulée restent refusés. Enfin, l'entrée concrète `RunAsync` refuse elle-même au précontrôle de protocole, sans périphérique ni certificat utilisé par ce test.

**Aucun crash SCM, redémarrage Windows ou état noyau réel n'est testé.** Pas de tests QUIC/synthétiques ni des anciennes suites dans cette reprise. DLL Agent locale : SHA-256 `6F2C8B5A898AAF419CE65A839EB9842844EFB41F15173891F74A78E4480E8872`, hors Git.

Périmètre : sources et tests client/service plus cette preuve existante. Aucun fichier pilote, README ou documentation générale modifié ; `DriverControlLab` et le codec ACK sont inchangés. Aucun accès VM, appel SCM, signature, installation, chargement ou production. `main` reste à `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`. Selon le cadrage administrateur, Secure Boot B sans HDC reste un blocage supplémentaire distinct ; aucune action n'est entreprise sur cette frontière.
