# Agent Windows — LAB_ONLY

## Sprint 11.1 — profil machine, étape locale

Pour une nouvelle installation de laboratoire, `service-lab.ps1 -Action Install -Scope LAB_ONLY -ExpectedGuestSmbiosUuid <uuid> -PublishDirectory <repertoire> -PilotProfiles` choisit le mode `--service-lab-pilot`. Au démarrage, le service charge `%ProgramData%\KermariaVpnLab\profiles.json` par le chargeur existant, avec les mêmes vérifications de chemin et d'ACL. Le manifeste version 2 doit être importé par un administrateur autorisé avant le démarrage ; une absence ou une erreur refuse le démarrage. Aucun réglage manuel de l'environnement SCM n'est nécessaire dans ce mode. Un service existant n'est pas modifié par ce choix ; son remplacement demande un processus de maintenance distinct.

Un objet de profil version 2 contient `CertificateDerBase64`, certificat public DER en base64 canonique. Son SHA-256 doit être identique à `Settings.CLIENT_SHA256` ; le magasin `LocalMachine\My` reste la source du certificat et de la clé privée. La préparation de connexion vérifie aussi les dates, le certificat CA, l'usage TLS client et la présence de la clé privée. La correspondance PnP/MAC et l'admission restent contrôlées par le parcours existant. Le mode historique conserve la lecture des profils version 1.

### Import local et rechargement

La commande locale élevée `Kermaria.Agent.exe --import-pilot-manifest <fichier.json> --organization <organisation>` approuve et publie un manifeste public `Version: 2` dans le chemin machine fixe. L'organisation passée en argument doit correspondre au manifeste ; après le premier import, elle doit aussi correspondre à celle déjà installée. `Revision` doit être strictement croissante. Le fichier complet, jusqu'à huit profils, remplace la version précédente : une révision égale ou antérieure est refusée. L'administrateur local valide donc l'origine et l'organisation du fichier avant import. Le manifeste n'est pas une politique signée et aucun téléchargement automatique depuis Web Admin n'est fourni.

Le JSON contient `Version`, `Revision`, `Organization` et `Profiles`. Chaque entrée utilise `Id`, `DisplayName`, `AuthorizedSids`, `Settings`, `CertificateDerBase64` et `CaDerBase64`. Les deux derniers champs sont des certificats DER publics en base64 canonique. `Settings` contient les mêmes 13 champs obligatoires que le profil historique (`LOCAL_IP`, `REMOTE_IP`, `REMOTE_PORT`, `LUID`, `INSTANCE_ID`, `MAC`, `ORGANIZATION`, `HUB`, `PORT`, `VLAN`, `SERVER_NAME`, `ROOT_SHA256`, `CLIENT_SHA256`). Chaque empreinte SHA-256 doit correspondre au DER fourni. Les adresses sont soumises aux contrôles LAB_ONLY existants. Le certificat client et sa clé privée doivent déjà exister dans `LocalMachine\My`, et la CA publique correspondante dans `LocalMachine\Root`. Aucun PFX ni secret n'est accepté dans le manifeste.

L'import exige un jeton administrateur élevé, contrôle les ACL et les ancêtres, écrit dans un fichier temporaire puis le publie par remplacement sur le même volume. Une entrée d'audit `requested` est exigée avant publication ; elle ne prouve pas que la publication a réussi. Le service en mode `--service-lab-pilot` exige un manifeste version 2 et vérifie périodiquement une nouvelle révision. Il conserve les anciens profils pendant une session active ou en quarantaine et ne remplace la liste qu'après sa fin. Le pipe est ensuite recréé avec les SID du nouveau profil. WPF utilise les commandes `list` et `connect` existantes. Le compteur de révision est protégé par les ACL locales : un administrateur capable de supprimer ou restaurer le fichier peut remettre son historique à zéro.

Le service vérifie la chaîne du certificat client vers la CA indiquée, avec révocation en ligne et refus si elle ne peut pas être vérifiée. Le serveur reste responsable de l'application de la politique signée. L'import n'établit pas que le moteur a appliqué la politique correspondante : l'admission serveur et le contrôle PnP/MAC restent nécessaires à la connexion. Ce parcours d'import et de rechargement n'a pas encore été vérifié dans les VM QUAL/C2.

## Reprise ciblée ACK/IPC — 3 novembre, 00:18 CET

Le contrat pilote examiné au commit intégré `e612bc065cb28b453210113eb3d02d30ddd296f3` ne définit toujours aucun ACK : KVL1 72 octets exige une sortie vide et refuse l'admission ; KVE1 24 → KVE0 32 reste un instantané. Aucun décodeur de succès ou nouveau format n'est ajouté au client. Les gardes de capacité et de recovery SCM demeurent fermées. Une nouvelle négociation versionnée devra être établie avec le noyau avant de modifier `DriverControlLab` ou `ReadinessContractLab`.

Le vrai endpoint commun aux deux pompes, `DriverFrameEndpointLab`, retient maintenant chaque opération TX_PULL/RX_PUSH et fait attendre une unique complétion de fermeture à tous ses appelants. La fermeture interdit de nouvelles opérations, annule le polling et attend le retour des IOCTL synchrones déjà engagés. Chaque direction n'accepte qu'un appel actif, tout en permettant TX et RX simultanés. Les réponses tardives après annulation sont refusées ; un RX déjà mis en traitement côté noyau ne peut pas être annulé par cette vérification. L'endpoint emprunte le handle de la session et ne le ferme jamais lui-même. Ce drainage local ne fournit aucun ACK ni preuve de drainage NDIS.

```powershell
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ipc-lifetime
python windows/client/Kermaria.Client.Tests/test-service-real-local-03.py <chemin-absolu-kvp-server-lab.exe> --no-ack-only
```

La garde `SessionOwnershipGuardLab` est uniquement en mémoire : elle ne constitue aucune preuve durable après arrêt du processus ou redémarrage Windows. La recovery fence actuelle refuse toute réconciliation ; ni KVI2/KVE0, ni un fichier « arrêt propre », ni un ancien ACK ne pourraient justifier une reprise. Les prérequis précis d'un ACK et d'une récupération sûre sont dans l'actualisation du [rapport service](../../../lab/evidence/phase10-realdata-trial/service-integration-03.md).

## Reprise du 3 novembre : fermeture du transport avant toute reprise

La reconnexion automatique du SCM reste fermée faute de recovery fence noyau. Le correctif de cycle de vie depuis `6d3d7ce` fait partager à tous les appelants de `QuicTransportLab.DisposeAsync` **la même tâche de fermeture**, y compris son échec. Un second appel ne signifie plus que le premier a terminé. La fermeture annule les deux directions, tente de fermer connexion puis flux même si l'une échoue, et attend également le retour des opérations de trames avant de terminer. Une trame retournée tardivement après annulation est refusée. Les certificats et la propriété de session restent ainsi retenus par l'orchestrateur jusqu'à cette complétion ; un échec entraîne la quarantaine existante.

Une erreur de trame scelle le codec et annule l'autre direction, puis remonte immédiatement à l'orchestrateur. Elle n'attend plus la fermeture native QUIC avant de permettre la demande KVX1. Le propriétaire de session réalise ensuite la fermeture finale, après révocation et drainage. Aucun ACK KVL1, recovery fence ou minuteur de reconnexion n'est ajouté.

Validation ciblée, sans dupliquer les campagnes précédentes :

```powershell
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-transport-lifetime
python windows/client/Kermaria.Client.Tests/test-service-real-local-03.py <chemin-absolu-kvp-server-lab.exe> --loss-only
```

Le premier test couvre les fermetures concurrentes/bloquées, la rétention des ressources après KVX1, la quarantaine et une lecture qui ignore l'annulation. Le second réutilise le banc loopback : une politique Ed25519 neuve expire après huit secondes ; le vrai serveur Rust ferme la session, le client reçoit une `QuicException`, révoque son bail simulé et termine sa fermeture. Une nouvelle tentative avec la recovery fence actuelle est refusée avant le réseau. Aucun appel de données ni périphérique noyau dans ce scénario. Les tests ne qualifient ni SCM installé ni drainage noyau ; voir l'actualisation du [rapport](../../../lab/evidence/phase10-realdata-trial/service-integration-03.md).

## Intégration service 03 — 2 novembre 2026

Le profil SCM exige aussi `KVPN_LAB_SESSION_PORT` (port virtuel KVP3 non nul, distinct du port UDP `REMOTE_PORT`) et `KVPN_LAB_SESSION_VLAN` (1..4094). Ces valeurs doivent être provisionnées depuis la politique autorisée ; aucune valeur active par défaut n'est fournie. La réponse KVP3 doit correspondre exactement à la MAC PnP, au port, au VLAN, à l'organisation et au hub du profil. Un ancien profil de codec sans port/VLAN ne peut pas correspondre à une admission réelle. La session de pompe porte l'identifiant KVP3 du serveur et la génération PnP réservée.

Le parcours préparé conserve KVE1 24 → KVE0 32, puis deux consommateurs bloqués, KVL1 72, puis ACK avant toute donnée. Il vérifie à nouveau génération, epoch et échéance du même bail avant et après l'appel d'admission, ainsi que la liaison de l'endpoint pilote. **Aucun ACK KVL1 n'est défini** : refus, succès vide et réponse inconnue restent fermés. Les gardes SCM de capacité et de réconciliation après redémarrage sont toujours inconditionnellement fermées, avant KVA1 ; ce travail ne les lève pas.

Après un futur ACK sûr, les pompes prévues limitent les trames au mode access sans tag, refusent une source TX différente de la MAC admise et une destination RX unicast différente de cette MAC. Broadcast et multicast restent acceptés pour les protocoles L2. Chaque direction vérifie la liaison de session/génération et la validité temporelle de l'admission avant lecture et avant remise. La politique serveur reste responsable des ACL, du VLAN access et des MAC distantes. Aucun tag VLAN n'est ajouté au contrat IPC.

Les événements `readiness` distinguent candidat et consommateurs préparés ; ils ne publient aucun état Connected. Le bilan `frames` compte `tx_pull` (copie reçue du pilote), `quic_write` (écriture locale acceptée par le transport), `quic_read` (trame consommée par la pompe) et `rx_push` (IOCTL local terminé). `delivery_remote=not_measured` et `rx_delivery_windows=not_measured` empêchent d'assimiler ces étapes à une livraison distante ou à la pile Windows. Aucun nonce de bail ou secret n'est journalisé. Une erreur du journal n'interrompt pas le drainage.

La tentative SCM reste unique. Une nouvelle tentative en processus exige fermeture/drainage terminés et révocation confirmée ; un résultat KVA1/KVX1 ambigu conserve la quarantaine. Le redémarrage SCM reste refusé faute de réconciliation noyau. Aucun minuteur de reconnexion automatique n'est ajouté.

Vérifications reproductibles, depuis la racine du dépôt :

```powershell
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-03
python windows/client/Kermaria.Client.Tests/test-kvl1-cross-contract.py
python windows/client/Kermaria.Client.Tests/test-service-real-local-03.py <chemin-absolu-kvp-server-lab.exe>
```

Le dernier banc lance uniquement un serveur Rust et une CRL HTTP sur loopback, avec une politique Ed25519 et des certificats éphémères. Il utilise les vrais transport, admission et orchestrateur .NET, mais un contrôle IOCTL simulé pour atteindre les refus KVL1 ; aucune ouverture de périphérique ni installation SCM. Deux cas sont attendus : refus KVL1 et succès sans ACK, tous deux sans TX/RX. Les clés temporaires CNG et les fichiers privés sont nettoyés. Ce banc ne prouve aucun datapath NDIS ni livraison Ethernet réelle. Voir [les résultats et limites de l'intégration 03](../../../lab/evidence/phase10-realdata-trial/service-integration-03.md).

## Phase 10 : garde de disponibilité (02/11/2026)

Le chemin SCM réel refuse l'activation du bail après admission KVP3 tant que le contrat noyau de disponibilité TX/RX et de lien n'est pas intégré. Le superviseur surveille la session pendant toute sa durée et arrête le service si elle se termine de manière inattendue. Les pompes raccordent les endpoints TX_PULL/RX_PUSH et QUIC ; une première demande KVX1 précède leur drainage, avec un nouvel essai à la fermeture. Si elle reste bloquée, son délai déclenche un échec borné côté superviseur sans libérer la poignée encore utilisée ; il ne constitue pas une confirmation de révocation. Les pompes et ces délais sont testés avec des doubles. La reconnexion automatique et la révocation immédiate pendant un IOCTL synchrone restent ouvertes. Voir la [proposition de contrat](PHASE10-CONTRAT-DISPONIBILITE.md).

## Validation de controle noyau sous Windows (01/11/2026)

Sur une seule VM Windows 11 `LAB_ONLY` avec pilote NDIS standard charge, `KermariaVpnLabAgent` (LocalSystem et SID de service unrestricted) a execute un test SCM : CAPS, lecture KVI2, binding exclusif KVB1 et refus des IOCTL TX/RX hors admission. Le controle est inaccessible au compte administrateur local (Win32 5). L evennement Application `kernel_ipc_probe` indique `PASS` et le service s arrete proprement. La variante de diagnostic exige `KVPN_LAB_CONTROL_SELFTEST=LAB_ONLY` et ne lance aucun tunnel. Voir [preuve](../../../lab/evidence/phase10-ipc-scm-01/README.md). Les indications plus anciennes ci-dessous decrivent les etats des phases precedentes.

Le script `service-lab.ps1` attend `-ExpectedGuestSmbiosUuid` (ancien `-ExpectedVmUuid` reste accepte comme alias) : cette valeur correspond a `Win32_ComputerSystemProduct.UUID` de la VM, **pas** a son `Get-VM.Id` Hyper-V.


L'agent expose l'inventaire local via le protocole IPC de lecture v1 décrit dans [l'ADR-012](../../../docs/ADR-012-CLIENT-WINDOWS.md). Une tentative de contrôle, de bail et de pompe de trames peut être explicitement configurée en laboratoire. Il ne fournit aucune connexion VPN ni modification de route ou DNS. `IAdapterProvider` refuse toute ouverture : il ne constitue pas un contrat IOCTL de données.

`DriverProtocolLab` encode le candidat borné [IPC noyau de phase 10A](../../driver/IPC-LAB.md) ; c'est une fonction pure, non reliée au fournisseur ni à un périphérique. Les identités et la génération sont des données de liaison à contrôler par un contexte noyau autorisé, jamais une preuve d'autorisation en elles-mêmes. Aucun état connecté ne découle de cet encodeur.

`DriverControlLab` prépare l'ouverture Win32 du contrôle NDIS, la vérification des capacités, la lecture KVI2/KVO2 de l'identité PnP opaque et de la MAC, puis la réservation locale LUID/génération par KVB1 et les appels de bail KVA1/KVR1/KVX1. KVI1 reste disponible. La tentative facultative SCM l'utilise ; les tests utilisent un faux IOCTL et aucun contrôle pilote n'a été ouvert. La réservation et le bail n'autorisent aucune trame dans le pilote actuel. Les codes TX/RX restent fermés.

`SessionOrchestratorLab` prépare une séquence explicite : comparaison du LUID, de l'identifiant PnP et de la MAC à un profil fourni par une source déjà autorisée, nouvelle lecture au moment de la réservation et refus si la génération ou l'identité change, puis admission QUIC complète. Il maintient la poignée pendant la pompe bidirectionnelle et les renouvellements, puis la révoque et la ferme après drainage. Le pilote actuel refuse les données ; aucun état VPN connecté n'est annoncé. Les IOCTL sont synchrones : une annulation est prise en compte entre appels, sans garantir l'interruption d'un appel noyau bloqué. Les tests d'orchestration utilisent des doublures ; ils ne démontrent pas une réservation pilote réelle. `OrganizationTagLab` fournit une étiquette SHA-256 tronquée à 16 octets dans KVA1 et KVK1 ; le noyau la compare au bail, mais elle ne prouve aucune autorisation d'organisation sans l'admission du serveur et la confiance envers le service.

Le parcours de données exige ALPN `kermaria-lab/3` sans repli vers KVP2. Sur le flux TLS 1.3/mTLS, KVP3 lie une réponse serveur à un nonce client et au certificat présenté ; elle transporte la MAC, le VLAN, le port, la révision et l'expiration issus du binding autorisé par la politique serveur. Avant KVA1, l'orchestrateur compare la MAC à KVI2 et au profil local, puis utilise l'identifiant de session serveur pour sa liaison de pompe. Le client ne vérifie pas indépendamment la signature Ed25519 de la politique et l'identité PnP n'est pas un champ signé de la politique v2. KVP2 reste dans les bancs hérités, sans droit d'activer les données. La [preuve KVP3 avec le serveur complet](../../../lab/interop/README.md) utilise un relais loopback Windows–WSL et ne passe pas par un pilote chargé.

Le point d'entrée SCM prépare une **tentative unique facultative** de cette séquence seulement si `KVPN_LAB_SESSION_ENABLED` vaut exactement `LAB_ONLY` dans l'environnement du service. Si l'activation et tous les paramètres connus de session sont absents, seul l'inventaire démarre ; une activation vide ou un paramètre de session présent sans activation explicite échoue au démarrage. Les valeurs `KVPN_LAB_SESSION_LOCAL_IP`, `REMOTE_IP`, `REMOTE_PORT`, `SERVER_NAME`, `LUID`, `INSTANCE_ID`, `MAC`, `ORGANIZATION`, `HUB`, `ROOT_SHA256` et `CLIENT_SHA256` sont toutes obligatoires avec le même préfixe. Les identités et empreintes sont en hexadécimal sans séparateur ; le LUID et le port sont décimaux. Les adresses sont des IP explicites loopback ou `198.18.0.0/15` ; aucune ne prouve l'isolation de l'OS. Les empreintes SHA-256 sélectionnent exactement un certificat dans `LocalMachine\Root` et un certificat avec clé privée accessible au service dans `LocalMachine\My`, ouverts en lecture seule. Aucun mot de passe ou secret n'est stocké dans ces variables. L'environnement SCM et les magasins doivent être protégés des modifications par des comptes non autorisés ; le profil n'est pas en lui-même une politique signée.

Après la double admission, le parcours SCM s'arrête actuellement avant KVA1 parce que la capacité de disponibilité noyau n'est pas établie. Le parcours expérimental de pompe prévoit un bail borné et des renouvellements, mais ne doit pas être activé tant que cette barrière reste fermée. Le pilote DATA_TRIAL refuse également les IOCTL TX/RX ; la barrière du service intervient avant toute activation du bail. Aucun état connecté n'est annoncé. Le service conserve l'inventaire pendant la tentative ; un échec de bail, de transport ou d'IOCTL arrête le service avec erreur. L'événement structuré `lab_session` contient seulement `cancelled` ou `failed`, sans secret. La révocation de certificat peut contacter les URL CRL/OCSP du certificat ; il faut les limiter au laboratoire dans une VM réellement isolée. Configuration, accès aux clés LocalSystem, gestion SCM et opérations pilote restent **non testés dans un service ou une VM**. Les tests du superviseur utilisent des tâches fictives, sans ouverture du pilote.

Le modèle d'orchestration prépare une proposition locale de bail, envoie KVA1 au contrôle pilote, vérifie KVR0, puis envoie KVX1 avant de fermer la poignée. Ces étapes restent hors du parcours SCM réel tant que la disponibilité noyau n'est pas établie ; les tests utilisent des doubles. Un retour normal inattendu de la pompe est traité comme une erreur. `SessionLeaseProtocolLab` encode le contrat coordonné avec le noyau : `KVA1` (LUID, génération, identité PnP, MAC, tag, nonce aléatoire et durée), réponse `KVR0` (échéance monotone), renouvellement `KVR1` lié au nonce et à l'échéance précédente, révocation terminale `KVX1`. Durée admise de 1 à 30 secondes. Un résultat malformé ou une échéance de renouvellement non croissante ferme l'automate local ; une erreur IOCTL ambiguë entraîne la fermeture de la poignée, sans rejouer la requête. Les tests utilisent un faux IOCTL : aucune activation de bail n'a été observée dans un pilote chargé. Les octets ne prouvent pas l'admission serveur au noyau ni la validité continue de QUIC. La surveillance continue, la révocation et le drainage atomique des **effets de données** à expiration, Pause/Halt et fermeture restent à intégrer avant TX/RX.

`DriverFrameEndpointLab` prépare le polling TX immédiat (`SUCCESS/0` signifie file vide) avec attente annulable de 10 ms, puis la copie d'une trame brute, et l'encodage RX KVK1. Il vérifie 60–1518 octets et est créé par le parcours SCM après activation du bail. Les essais sont faits avec faux IOCTL ; les vrais codes TX/RX restent refusés côté pilote. Un appel `DeviceIoControl` synchrone déjà engagé ne peut pas être interrompu par le jeton d'annulation de la pompe.

Le point d'entrée SCM signale l'échec initial ou l'arrêt inattendu avec un code non nul. Après demande d'arrêt, il attend au plus cinq secondes la fin de l'agent avant de signaler l'échec. Si un IOCTL synchrone reste bloqué, le superviseur attend encore cette tâche : la fin effective du travail et la libération de la poignée ne sont pas garanties par ce délai. Le mode processus détecte également un échec initial du pipe et un arrêt inattendu après l'annonce de disponibilité. Les transitions, la limite d'attente et l'annulation normale sont testées en processus, sans SCM.

Le [script de gestion](../service-lab.ps1) refuse RDC-07 et les noms connus de l'hôte SRV-01, exige le mode LAB_ONLY, un UUID non nul correspondant à la machine et les droits d'administrateur. Il refuse un service de même nom dont le chemin ou le compte diffère et refuse de réutiliser le répertoire d'installation. Ces contrôles sont des garde-fous : l'UUID et la détection d'hyperviseur ne prouvent pas à eux seuls l'identité ni l'autorisation du laboratoire. La suppression du service conserve les fichiers publiés ; leur retrait doit être fait séparément après vérification sur la VM.

Pour une nouvelle installation manuelle, le script ne configure aucune action de reprise SCM, afin d'éviter une nouvelle tentative avant confirmation du drainage de la session précédente. Les installations existantes ne sont pas modifiées : vérifier leurs actions avec `sc.exe qfailure` avant toute recette. Ce comportement n'a pas été vérifié dans une VM.

Compilation et tests locaux :

```powershell
dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj
./windows/client/Kermaria.Client.Tests/test-service-config.ps1
./windows/client/test-process-lab.ps1
```

Le test IPC lit la DACL du pipe réellement créé en processus : héritage désactivé, règles SYSTEM, refus réseau et droits interactifs sans création d'instance. Il contrôle les règles déclarées, pas les accès effectifs de plusieurs comptes distincts. Le test PowerShell inspecte statiquement le script sans appeler SCM.

**Limites :** aucun service n'a été installé ou démarré sous SCM pour ces changements ; reprise SCM, arrêt réel et événement Windows ne sont pas validés en VM. L'accès au pipe entre utilisateur standard et LocalSystem, les ACL effectives et l'identité applicative restent à vérifier. Le défi et le SID du serveur ne prouvent ni l'identité d'une application ni une protection complète contre le déni de service. Une VM isolée explicitement autorisée et identifiée ainsi qu'un retour arrière sont requis avant essai SCM ; aucune installation de pilote n'est autorisée par ce script.
# Pilotage du service LAB_ONLY (IPC version 1)

Le service garde le pipe d'inventaire historique. Il crée le pipe de commande
`KermariaVpnLabPilotV1` uniquement si `KVPN_LAB_PILOT=LAB_ONLY` est présent dans
son environnement machine. Dans ce mode, les anciennes variables
`KVPN_LAB_SESSION_*` sont ignorées et aucune session ne démarre automatiquement.
`KVPN_LAB_PILOT_PROFILE_FILE` désigne un fichier local unique chargé au démarrage.
Redémarrer le service pour prendre en compte une modification de profil.

Le fichier UTF-8, de 64 Kio au maximum, contient entre un et huit profils. Les
noms de propriétés sont sensibles à la casse ; aucune propriété supplémentaire,
clé répétée, PFX, clé privée ou mot de passe n'est accepté. Les identifiants de
profil contiennent seulement lettres/chiffres ASCII, point, tiret ou souligné.
Exemple de structure à compléter avec les valeurs réelles et la nouvelle PKI de
laboratoire (les valeurs ci-dessous ne sont pas un profil utilisable) :

```json
{
  "Version": 1,
  "Profiles": [{
    "Id": "client-a",
    "DisplayName": "Laboratoire A",
    "AuthorizedSids": ["S-1-5-21-111-222-333-1001"],
    "Settings": {
      "LOCAL_IP": "198.18.10.3",
      "REMOTE_IP": "198.18.10.1",
      "REMOTE_PORT": "4433",
      "LUID": "1",
      "INSTANCE_ID": "11111111111111111111111111111111",
      "MAC": "020000000001",
      "ORGANIZATION": "org-lab",
      "HUB": "hub-lab",
      "PORT": "1",
      "VLAN": "1",
      "SERVER_NAME": "relay.lab",
      "ROOT_SHA256": "0000000000000000000000000000000000000000000000000000000000000000",
      "CLIENT_SHA256": "0000000000000000000000000000000000000000000000000000000000000000"
    }
  }]
}
```

Les 13 valeurs `Settings` sont des chaînes correspondant aux suffixes des
anciennes variables `KVPN_LAB_SESSION_*`. `INSTANCE_ID` est l'identité noyau de
16 octets en hexadécimal, `MAC` les six octets sans séparateur, et les empreintes
SHA-256 désignent les certificats dans `LocalMachine\Root` et `LocalMachine\My`.
Le certificat client doit avoir sa clé privée accessible au service LocalSystem.
Les SID désignent des comptes individuels : l'autorisation utilise le SID réel du
jeton du client interactif, et non un SID fourni par la requête.

Un administrateur de laboratoire peut vérifier le contenu du JSON, calculer son
empreinte SHA-256, puis utiliser `Prepare-PilotProfile-LAB.ps1` sous Windows
PowerShell 5.1 élevé avec `-SourceJson`, `-NewDirectory` et `-ExpectedSha256`.
Le script refuse une destination existante, vérifie l'empreinte des octets lus et
crée le nouveau répertoire avec une ACL protégée SYSTEM/Administrators. Il ne
modifie ni le service ni le pilote. Le parent et les ancêtres doivent déjà être
administrés : le service refuse les points de réanalyse, lecteurs non fixes,
propriétaires non fiables et ACL autorisant des écritures ou suppressions non
fiables. La validation ne corrige jamais ces ACL automatiquement. Conserver la
source uniquement dans un emplacement de travail fiable.

La commande `Kermaria.Agent.exe --validate-pilot-profiles <chemin>` effectue la
validation du fichier et affiche seulement les ID, libellés et précontrôles
de la clé machine enrôlée, du miniport et des certificats ; elle ne démarre ni service ni tunnel. `ready` est un précontrôle
local, pas une admission QUIC. L'accès aux clés peut différer entre le compte de
validation et LocalSystem. La politique signée, la CRL, l'identité réelle du
miniport et l'admission restent contrôlées pendant la connexion.

Les commandes `connect` et `disconnect` acceptées sont asynchrones. Seul l'ACK
réel de disponibilité fait publier `Connected` ; `Disconnected` après une
session exige une révocation finale confirmée et la fin du travail. Une
révocation ou un drainage non confirmé entraîne `Quarantine`. Les réponses de
statut ajoutent `profileId` pour la session visible par l'appelant. Un arrêt SCM
attend le drainage et rapporte une erreur si la révocation n'est pas confirmée.

`Test-PilotService-LAB.ps1` lance les tests ciblés dans un projet temporaire :
ils utilisent des doubles et ne prouvent pas une session ou un pipe natif.
# Sprint 11.2 — politique L3 machine LAB_ONLY

Un profil machine version 2 peut porter `L3Required: true`. Ce drapeau exige une
autorisation effective ; il n'accorde aucun droit. En son absence, le parcours L2
existant reste disponible. La génération QUIC de 16 octets provient de l'admission
KVP3 et est transmise après ACK ; elle est distincte du GUID local de commande.

Le client HTTPS joint l'adresse et le port du relais configurés pour QUIC, présente
le certificat machine et utilise la racine épinglée, le nom serveur, TLS 1.3 et la
révocation en ligne. Le relais authentifié atteste la signature et le chargement
effectif de la révision Rust ; le service ne possède pas de clé publique Ed25519
de politique et ne vérifie pas indépendamment cette signature. Il compare le
document retourné, son empreinte, son expiration, l'identité, la révision, la
génération QUIC et les routes et DNS filtrés. Aucun jeton d'administration n'est
utilisé par le client machine.

Le miniport doit déjà posséder une adresse IPv4 privée dans le sous-réseau de la
passerelle signée. Le service vérifie son identité PnP, MAC, LUID et index, puis
vérifie à nouveau l'inventaire après la requête. Il ne configure pas cette adresse
et cette vérification ne prouve pas la joignabilité du voisin.

Le backend NRPT natif est indisponible : tout droit contenant du DNS échoue ; le
gestionnaire tente de révoquer les éventuelles routes déjà créées et conserve le
journal si cette révocation n'est pas confirmée. Le modèle de conflit et de
journal est testé sur doubles.
Une future intégration des méthodes CIM [Add](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/dnsclientpsprov/add-ps-dnsclientnrptrule)
et [Remove](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/dnsclientpsprov/remove-ps-dnsclientnrptrule)
doit tenir compte de l'absence de suppression atomique conditionnée par une
empreinte ; une comparaison avant suppression laisse une course possible. Après
redémarrage, une propriété indémontrable reste ambiguë et interdit la suppression.
Les tests synthétiques ne prouvent ni échange mTLS réel ni mutation réseau Windows.

Une revendication de propriété n'est retirée qu'après observation de l'absence de
la règle. Une erreur explicitement signalée par le fournisseur comme antérieure à
toute tentative de suppression permet un nouvel essai après relecture ; toute
autre erreur rend la propriété ambiguë et interdit une nouvelle suppression tant
que la règle persiste, même si son instantané semble identique.

Le 4 novembre 2026, une vérification locale en lecture seule de la passerelle
WMI `PS_DnsClientNrptPolicy.Get` avec `Effective=true` a renvoyé un objet nul,
sans statut ni sortie ; la commande Windows de lecture correspondante trouvait
zéro règle effective. Cette observation ne démontre pas qu'un objet nul signifie
toujours une table vide : le traiter comme tel pourrait masquer un échec de
précontrôle. Le paquet Microsoft `System.Management` 10.0.14 a pu être restauré,
mais aucun backend WMI n'a été activé ni paquet ajouté au projet. Il reste à
qualifier les réponses et erreurs du fournisseur en processus, notamment avec une
politique effective non vide, avant de remplacer le backend indisponible.
# Politique machine et état client

Le service lit `service-runtime.json` dans le répertoire client protégé sous ProgramData. Le schéma reste `kermaria-service-runtime-v1`. L'objet facultatif `presentationPolicy` accepte `allowAdvanced`, `forcedProfileId`, `allowDisconnect` et `allowProfileChanges`. Le booléen facultatif `advancedRequiresAdministrator` protège les opérations avancées par le jeton Windows de l'appelant. Les restrictions sont évaluées par le service. Une politique illisible ou invalide entraîne `policy_unavailable` et une nouvelle lecture, sans interpréter une erreur d'accès comme une absence de fichier. La mise à jour doit remplacer atomiquement le fichier dans son répertoire protégé.

Les réponses `ClientInfo` et `Status` exposent `ConnectedAt` en UTC lorsque le service possède la date de transition d'une session connectée. Le champ est omis dans les autres cas et lorsque plusieurs sessions administrées rendent la date ambiguë. `ClientInfo.Info.DetailedState` vaut `Reconnecting` pour une reprise locale non administrée effectivement programmée, et `null` sinon. `State` et l'état de santé conservent leurs valeurs habituelles. La reprise des sessions administrées et Always On n'est pas encore représentée par ce détail.

Le profil imposé est contrôlé sur les connexions locales et les démarrages Always On administrés. Le parcours Always On signé conserve ses contrôles d'autorité, d'identité, de révision et de liaison. Son adaptateur natif dépend d'une autorité installée qui n'est pas enregistrée dans cette version. Une politique machine devenue invalide est relue sans arrêter les boucles. La modification d'une politique ne coupe pas rétroactivement une session locale non administrée. La distribution GPO/MDM et la qualification native des mises à jour concurrentes restent à réaliser.
