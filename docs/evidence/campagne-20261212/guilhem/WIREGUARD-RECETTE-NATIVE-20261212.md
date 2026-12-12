# WireGuardNT : recette serveur à transmettre à Maxwell — 12 décembre 2026

Base `344f862cb6b73c6ac79e783892d03a633341fe00`. Le client géré appelle déjà `session.ObserveAsync`, puis `ActiveSessionEvidence.Capture` et le service publie `SessionStatus` : compteurs, handshake et routes existent dans le contrat. Aucun fichier Agent partagé n'a été modifié. `ManagedNativeWireGuard.cs` n'existe pas à cette base.

## Livrable et portée

`lab/native-protocols/Invoke-WireGuardNativeRecipe.ps1`, assisté de `WireGuardRecipeNative.cs`, s'exécute uniquement par Maxwell sur la passerelle Windows de recette autorisée, avec PowerShell 7 et les droits locaux prévus. Il ne crée ni ne configure carte, service, pilote, route ou bail. La phase active charge la DLL WireGuardNT dont l'empreinte est fournie, interroge la version du pilote déjà actif et ouvre **un adaptateur existant** ; version nulle ou adaptateur absent entraîne un refus. Le code retient des handles de chemin sans partage de suppression, refuse les points de réanalyse, contrôle le SHA-256 et charge les dépendances depuis System32. Les tampons de configuration sont effacés ; aucune configuration brute ni clé privée n'est écrite dans les reçus.

Le script lit `protocols` sur le pipe Host après comparaison du PID du serveur au service SCM SYSTEM. **Cette opération n'est pas parfaitement passive** : le Host vérifie son état, et sa logique `SetFault` peut fermer l'admission si un écart est détecté. Maxwell doit donc l'employer uniquement dans le périmètre et avec le retour arrière du banc. Le script ne contourne aucune ACL : une lecture refusée est un échec.

- `Baseline` exige RemoteAccess absent ou arrêté, un Host prêt configuré WireGuard seul, aucune réservation non close et aucune carte Kermaria VPN préexistante sur cette passerelle dédiée.
- `Active` lit deux fois le pair de la même carte et exige le même digest de clé publique, la même version du pilote, un handshake récent, des compteurs Tx **et** Rx croissants et la route Windows sélectionnée vers le /32 du client sur cette carte. Il confronte les deux lectures aux entrées `active` cohérentes du journal Host : bail, clé, GUID/LUID, adresses et échéance. L'ancre et le journal doivent correspondre ; leur lecture s'effectue en mémoire, sans les copier dans la preuve. L'identité du processus Host doit rester la même.
- `Closed` exige le même bail marqué fermé, aucune réservation non close, la disparition de son interface ainsi que l'absence d'adresses et de routes sur son ancien index. Une réutilisation légitime de l'index peut donc conduire à un refus conservateur.
- `Compare` recoupe les trois reçus, leur ordre, l'identité pseudonymisée du Host et le bail. Chaque phase crée un JSON distinct et ne remplace jamais un fichier existant. Les reçus ne sont pas signés : ils doivent être conservés dans le circuit de preuve de Maxwell.

Depuis la reprise de 22 h 14 Paris, `Closed` ajoute `activeReceiptSha256`, calculé sur les octets du reçu actif utilisé pour contrôler la restitution. `Compare` exige cette même empreinte et refuse un reçu remplacé ou un reçu de clôture antérieur qui ne l’a pas enregistrée. Conserver les octets originaux sans réexporter le JSON. Les fixtures refusent un changement d’interface sous le même bail, un autre bail, un handshake avec compteurs immobiles et des compteurs croissants sans handshake. Le seul résultat positif de `Compare` garde la portée `server_native_observation_only`.

La lecture du reçu actif par `Closed` et `Compare` vérifie également les deux handshakes. Elle reprend la fenêtre de 180 secondes de la phase `Active`, mesurée à l’heure du second relevé. La fixture a reproduit une clôture acceptée malgré un handshake absent. Le correctif refuse les valeurs absentes, périmées ou postérieures au relevé, y compris si l’empreinte du reçu de clôture correspond. Un reçu historique complet reste comparé aux heures de sa propre capture. Le test `Test-WireGuardRecipeFlow.ps1` passe sur fixtures locales.

La progression des compteurs et le journal `active` ne démontrent pas à eux seuls la remise de données applicatives, le permis WFP effectif ou le refus après révocation. Le scénario client, le trafic utile bidirectionnel et les refus attendus doivent être observés indépendamment. `Compare` conclut uniquement à l'observation serveur limitée. En cas d'échec, le code fournit un verdict FAIL et un code expurgé lorsque l'écriture du reçu est possible ; conserver le reçu et ne pas réinitialiser le journal.

## Commandes de recette

Déployer ensemble le script et son helper `.cs` dans un répertoire de travail privé du banc. Les variables ci-dessous sont renseignées par Maxwell depuis la configuration et les artefacts vérifiés du banc ; les valeurs entre chevrons sont des substituts, pas des valeurs à saisir littéralement. Utiliser un répertoire de sortie privé, existant et réservé à cette exécution. Aucun mot de passe, clé privée ou jeton ne doit figurer dans la ligne de commande ou les journaux.

```powershell
$recipe = '<chemin du script>\Invoke-WireGuardNativeRecipe.ps1'
$receiptDir = '<répertoire privé existant des reçus>'
$hostPipe = '<nom du pipe Host de ce banc>'
$stateRoot = '<répertoire local du journal Host>'
$run = [guid]::NewGuid()

# Avant connexion : aucun adaptateur WireGuard de la recette ne doit exister.
pwsh -NoProfile -File $recipe -Phase Baseline -RunId $run -HostPipe $hostPipe -StateRoot $stateRoot -OutputPath (Join-Path $receiptDir 'baseline.json')

# Après connexion produit autorisée : valeurs relevées du banc, empreinte obtenue de la provenance vérifiée.
$adapter = '<nom exact de la carte créée pour ce bail>'
$dll = '<chemin DOS absolu local de wireguard.dll>'
$dllSha256 = '<SHA-256 vérifié de cette DLL>'
$localIp = '<IPv4 WireGuard serveur>'
$peerIp = '<IPv4 attribuée au client>'
# Pendant la fenêtre d'échantillonnage, générer le trafic autorisé dans les deux sens depuis le banc.
pwsh -NoProfile -File $recipe -Phase Active -RunId $run -HostPipe $hostPipe -StateRoot $stateRoot -AdapterName $adapter -LibraryPath $dll -LibrarySha256 $dllSha256 -LocalIp $localIp -PeerIp $peerIp -SampleSeconds 30 -OutputPath (Join-Path $receiptDir 'active.json')

# Après fermeture ou révocation décidée par Maxwell et constatée côté client.
pwsh -NoProfile -File $recipe -Phase Closed -RunId $run -HostPipe $hostPipe -StateRoot $stateRoot -ActiveReceipt (Join-Path $receiptDir 'active.json') -OutputPath (Join-Path $receiptDir 'closed.json')
pwsh -NoProfile -File $recipe -Phase Compare -RunId $run -BaselineReceipt (Join-Path $receiptDir 'baseline.json') -ActiveReceipt (Join-Path $receiptDir 'active.json') -ClosedReceipt (Join-Path $receiptDir 'closed.json') -OutputPath (Join-Path $receiptDir 'compare.json')
```

À chaque phase, arrêter la recette si le code de sortie est non nul. `RemoteAccess` n'est jamais arrêté par le script. Maxwell relève séparément les versions et empreintes des MSI et binaires, l'état client avant/pendant/après, les données utiles reçues dans chaque sens, les refus d'admission et l'arrêt du trafic après retrait du droit. Pour vérifier le client, employer son parcours de statut autorisé : le contrôle `SessionStatus` peut être réservé au superviseur ou à SYSTEM et ne doit pas être contourné par un pipe direct. Un reçu serveur `Closed` ne prouve pas à lui seul que la fermeture provient d'une révocation.

## Tests locaux et limites

- `pwsh -NoProfile -File lab/native-protocols/Test-WireGuardRecipeNative.ps1` : compilation du helper en mémoire, fixtures ABI pair/compteurs/préfixe, journal/ancre et refus d'une DLL absente. Aucun adaptateur ni pilote interrogé.
- `pwsh -NoProfile -File lab/native-protocols/Test-WireGuardRecipeFlow.ps1` : quatre phases et refus sur compteurs immobiles, changement de pair, de route ou de Host avec doubles en mémoire ; aucun pipe, réseau ou pilote interrogé.

La lecture réelle du pipe, du journal concurrent, de l'ABI WireGuardNT et de la sélection de route Windows reste **non exécutée et non qualifiée** dans ce lot. Les tests ne prouvent pas que la DLL du banc exporte les symboles attendus, ni que la lecture fonctionne sur le MSI installé. Maxwell devra conserver le premier résultat, y compris tout FAIL, avant d'interpréter le scénario.
