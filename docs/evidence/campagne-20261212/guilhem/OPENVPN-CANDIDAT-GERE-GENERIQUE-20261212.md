# OpenVPN Community · candidat de recette Windows

Le candidat utilise le Host, le courtier Kerberos/mTLS et les baux gérés existants. Un Host provisionné expose OpenVPN dans la console Web avec l’admission fermée. L’administrateur l’ouvre pour les nouvelles connexions. Côté client, l’Agent présente une connexion OpenVPN quand le profil géré dispose d’un plan protégé. Le client et la CLI utilisent la sélection du profil et l’opération ON habituelles.

## Construire la variante

Utiliser une version de recette attribuée par l’intégrateur et un répertoire neuf pour chaque paquet. Les paramètres habituels de signature et les intrants vérifiés du serveur et du client sont requis.

| Paquet | Entrée de construction | Sélection de la variante |
| --- | --- | --- |
| Serveur | `server/production-edition/msi/Build-Msi.ps1` | `-OpenVpnCommunityCandidate -SourceCommit <SHA de main>` sur `main`. Compilation hors ligne dans son propre répertoire Cargo. Le script refuse la publication et les autres variantes LAB simultanées. |
| Client | `windows/msi/production-client/Build-ProductionCandidate.ps1` | `-OpenVpnCommunityCandidate -SourceCommit <même SHA>`. Le parcours accepte un checkout détaché strictement propre d’un commit intégré à `main`. Le travailleur Kermaria entre dans le payload signé. |

Les MSI portent le suffixe `-x64-LAB-OPENVPN.msi`, le marqueur `KERMARIA_LAB_OPENVPN_CANDIDATE=1` et les identités de mise à niveau du produit actuel. Les deux scripts compilent les composants concernés avec `-p:KermariaOpenVpnCommunityCandidate=true`. Cette propriété ajoute `KVP_OPENVPN_CANDIDATE` et conserve les constantes produit existantes. La feature Cargo `community-worker` ajoute les opérations du travailleur et du générateur de profil dans `kvp-server-production.exe`. Le client construit `kvp-openvpn-client-worker.exe` depuis le manifeste propre de `crates/kvp-openvpn` avec la même feature.

Après vérification de la signature Windows, chaque constructeur extrait son MSI avec WiX. Le reçu `extraction-verification.json` associe l’identifiant MSI, le chemin d’installation et le SHA-256 de chaque fichier, ainsi que l’empreinte du binaire de maintenance. Côté serveur, l’extraction recoupe aussi le manifeste d’exécution et son CMS détaché. Côté client, l’extraction part de l’inventaire du payload signé. Le reçu couvre le conditionnement, et la preuve de connexion relève du banc Windows.

Le paquet OpenVPN Community, le pilote TAP-Windows6 approuvé, les certificats, les règles, les profils et le provisionnement relèvent de l’administrateur du banc. Sur une installation vierge, le service de passerelle natif requiert un enregistrement et un démarrage manuels. Les MSI standard ferment la sélection OpenVPN.

## Préparer le fournisseur et le client choisis

1. Établir le [courtage Managed Native](../../../../server/production-edition/msi/NATIVE-GATEWAY.md) sur un serveur autonome autorisé. Relire le hub, le sujet Kerberos réellement accepté, l’enrôlement mTLS du poste, la clé de signature des droits et les listes de révocation fraîches. Les deux écoutes de contrôle ont des ports distincts. Vérifier la validité du certificat serveur, les CA et les CRL sur cette fenêtre de recette. Choisir un droit réseau routes seules pour le premier essai.
2. Préparer un Host dédié avec `enabledProtocols` égal à `["openvpn"]`. Cette liste définit le fournisseur provisionné. Renseigner le sous-bloc IPv4 du tunnel dans les champs `ras*` du contrat Host, le NAT emprunté et les réservations approuvées. Le trajet emploie Community avec une carte TAP dédiée pour le tunnel IPv4 et laisse RRAS hors du rôle. L’inscription `openvpn-provider.json` se place dans `stateRoot`. Renseigner son SHA-256 dans `openVpnRegistrationSha256` du runtime.
3. Créer sur le serveur et le client une copie privée des travailleurs signés provenant de leurs MSI respectifs. Le chemin du serveur correspond à une copie de `engine/kvp-server-production.exe`. Le client emploie la copie du fichier `service/kvp-openvpn-client-worker.exe`. Épingler le SHA-256 des fichiers effectivement sélectionnés, avec propriétaire et accès réservés à SYSTEM et aux administrateurs et sans redirection. Vérifier également l’exécutable Community AMD64 et les quatre dépendances du paquet approuvé. Préparer une carte TAP Windows dédiée par rôle et vérifier son GUID, son identifiant PnP, sa MAC et l’absence initiale d’adresse IPv4.
4. Générer les octets du profil serveur par `kvp-server-production.exe --community-server-profile`. L’entrée est un JSON UTF-8 précédé de sa taille sur quatre octets non signés en ordre little-endian. Renseigner `listen` au format IPv4:port, `gateway`, `prefixLength`, le `tapGuid` sans accolades, `localCertificateThumbprint`, `clientCa` et `clientCrl`. Les fichiers publics portent `path` et `sha256`. L’opération renvoie les octets bruts du profil sur stdout. Conserver ces octets dans le fichier privé `profileFile`. Le worker compare le profil exact au plan avant de lancer Community.
5. Pour le client installé, placer `openvpn-provider-<id-du-profil-de-base>.json` dans le répertoire de profils protégé `%ProgramData%\KermariaVPN\Client`. Le profil de base sélectionne le même hub et comporte l’origine Kerberos. Le client doit disposer du certificat machine avec sa clé dans le magasin Windows et du fichier de confiance gérée `update-config.json`. Le plan pointe vers la copie privée du worker et le répertoire privé existant de travail. Les identités et droits effectifs sont vérifiés dans les enveloppes du courtier au moment de la connexion.

| Inscription ou plan JSON | Champs camelCase |
| --- | --- |
| Serveur | `workerExecutable`, `workerSha256`, `package`, `profileFile`, `listen`, `listenPort`, `tap`, `clientCa`, `clientCrl` |
| Client | `workerExecutable`, `workerSha256`, `package`, `tap`, `machineCertificateThumbprint`, `serverCa`, `serverCrl`, `workRoot` |
| `package` | `executable`, `imageSha256`, `opensslCryptoSha256`, `opensslTlsSha256`, `pkcs11Sha256`, `vcRuntimeSha256` |
| `tap` | `interfaceId`, `pnpInstanceId`, `macHex` |
| CA et CRL publiques | `path`, `sha256` |

## Précontrôle du provisionnement hors admission

Sur le serveur, l’ACL du répertoire d’installation MSI donne un droit de lecture hérité aux utilisateurs. Le Host refuse ce droit sur le fichier désigné par `workerExecutable`. Utiliser une copie distincte sous un ancêtre protégé déjà approuvé. Le précontrôle emploie la même garde de propriétaire et de DACL que le Host. Côté client, l’Agent exige un propriétaire de confiance, une DACL présente et des droits d’écriture réservés aux identités prévues.

L’administrateur prépare la copie depuis le binaire signé de son installation. Renseigner les trois variables avant exécution sur le rôle approuvé. Le dossier est neuf. La commande applique la DACL au nouveau dossier et à sa copie. L’empreinte attendue vient du reçu du MSI exact figurant plus bas.

```powershell
# Chemins absolus choisis par l’administrateur du rôle de recette.
$installedWorker = '<worker Kermaria installé>'
$privateFolder = '<nouveau dossier sous un ancêtre protégé>'
$approvedWorkerSha = '<SHA-256 du worker extrait du MSI exact>'

if (Test-Path -LiteralPath $privateFolder) { throw 'Dossier privé neuf requis.' }
if ((Get-FileHash -LiteralPath $installedWorker -Algorithm SHA256).Hash -ine $approvedWorkerSha) {
    throw 'Worker installé différent du reçu.'
}
$admin = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$directoryAcl = [System.Security.AccessControl.DirectorySecurity]::new()
$directoryAcl.SetOwner($admin)
$directoryAcl.SetAccessRuleProtection($true, $false)
foreach ($sid in @($system, $admin)) {
    $directoryAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
$null = New-Item -ItemType Directory -Path $privateFolder
Set-Acl -LiteralPath $privateFolder -AclObject $directoryAcl
$privateWorker = Join-Path $privateFolder ([IO.Path]::GetFileName($installedWorker))
Copy-Item -LiteralPath $installedWorker -Destination $privateWorker
$fileAcl = [System.Security.AccessControl.FileSecurity]::new()
$fileAcl.SetOwner($admin)
$fileAcl.SetAccessRuleProtection($true, $false)
foreach ($sid in @($system, $admin)) {
    $fileAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
}
Set-Acl -LiteralPath $privateWorker -AclObject $fileAcl
if ((Get-FileHash -LiteralPath $privateWorker -Algorithm SHA256).Hash -ine $approvedWorkerSha) {
    throw 'Copie privée différente du reçu.'
}
```

Le plan serveur ou client renseigne `workerExecutable` avec `$privateWorker` et `workerSha256` avec `$approvedWorkerSha`. Côté serveur, publier ensuite le SHA-256 des octets définitifs de `openvpn-provider.json` dans `openVpnRegistrationSha256`. Le `listen` et `listenPort` désignent la même écoute UDP sur `physicalAddress`. Le `profileFile` conserve les octets bruts générés par l’opération de rendu.

Côté client, préparer le profil de base depuis le circuit administré, sous `%ProgramData%\KermariaVPN\Client`. Le document `profiles.json` porte `Mode` égal à `ACTIVE_CANDIDATE` et contient `Profiles`. L’entrée sélectionnée porte `DeploymentScope` égal à `PREPRODUCTION_CANDIDATE`, `Protocol` égal à `kermaria` et une authentification de base par certificat. L’origine Kerberos est `WindowsAuthenticationEndpoint`, au format `https://<nom-du-serveur>:<port>/api/v1/client/windows-network-grant?clientId=<id-enrôlé>`. `ServerName` reprend le même nom. Dans `update-config.json`, `clientId`, `deploymentScope` et `clientCertificateSha256` correspondent au profil. `metadataPublicKey` contient le SPKI P‑256 public approuvé, encodé en base64. Le plan Community référence par empreinte le certificat machine de ce profil dans `LocalMachine\My`, et le fichier porte le nom `openvpn-provider-<Id>.json`. L’import TLS courant de l’interface refuse l’origine Kerberos. Le client présente le profil OpenVPN nouvellement provisionné par son propre identifiant.

Préparer les deux outils de recette avec le SDK .NET 10 sur le poste de développement habilité, dans un checkout de recette et des répertoires d’artefacts dédiés. Conserver chaque dossier de sortie avec ses dépendances.

```powershell
# Sur le poste de développement, choisir deux répertoires d’artefacts de recette.
dotnet build windows/server/Kermaria.NativeGateway.Host/Tests/Host.Tests.csproj -c Release -p:KermariaOpenVpnCommunityCandidate=true --artifacts-path $serverArtifacts
dotnet build windows/client/Kermaria.ManagedNative.Tests/Kermaria.ManagedNative.Tests.csproj -c Release -p:KermariaOpenVpnCommunityCandidate=true --artifacts-path $clientArtifacts
```

Lancer le précontrôle avec l’environnement .NET 10 déjà habilité pour l’outillage de recette. `$serverProbeDll` et `$clientProbeDll` désignent respectivement `Host.Tests.dll` et `Kermaria.ManagedNative.Tests.dll` dans les dossiers compilés. Les variables de configuration désignent les fichiers de l’instance réellement choisie. Prendre le SHA-256 attendu dans le reçu indépendant du MSI, avant toute copie.

```powershell
# Serveur. Le runtime JSON contient stateRoot et la référence de l’inscription.
dotnet $serverProbeDll --openvpn-provisioning $runtimeJson $approvedServerWorkerSha

# Client. Utiliser l’Id réel du profil de base géré.
dotnet $clientProbeDll --openvpn-provisioning $clientRoot $baseProfileId $approvedClientWorkerSha
```

Le résultat `PASS_LOCAL_PROVISIONING` couvre les fichiers et contrôles locaux du rôle. Un refus identifie l’étape à corriger. `provider_plan` côté client et `provider_bindings` côté serveur refusent les objets TAP, paquet, CA ou CRL absents, nuls ou incomplets. `worker_private_path` côté serveur indique notamment une DACL héritée incompatible. `worker_pin` indique une épingle de plan différente du reçu. `worker_content` ou `worker_path_or_content` indique que la copie ne satisfait pas le contrôle du fichier. `base_profile`, `kerberos_metadata` et `machine_certificate` isolent les divergences du profil client.

Le précontrôle relit les empreintes des cinq fichiers du paquet Community et le contenu PEM borné des CA et CRL. Une réponse positive indique la concordance des empreintes et le décodage complet des objets déclarés. La vérification Authenticode du fournisseur reste à la charge du worker lors de l’admission. Les commandes lisent les fichiers et le magasin local du client, sans démarrer de service, de worker ni de dialogue réseau. La signature de la copie découle de l’égalité exacte avec le binaire signé du reçu. Le pilote et le TAP, la chaîne et la révocation en service, Kerberos, mTLS, WFP et le trafic restent des contrôles de recette. Une interdiction locale d’exécuter l’outil arrête ce précontrôle.

## Activer, observer et fermer

1. Une fois la baseline et le Host démarrés explicitement par l’administrateur, ouvrir **Protocoles VPN → Passerelle native**. Attendre la confirmation du moteur et vérifier qu’OpenVPN est provisionné et décoché sur ce nouveau Host. Tester un refus d’admission dans cet état. Cocher **OpenVPN**, puis **Appliquer** et relire la nouvelle révision.
2. Depuis la session Windows du sujet autorisé, choisir la connexion OpenVPN du bon serveur et hub, puis **ON**. La CLI équivalente utilise `Kermaria.ServiceHost.exe --client profiles` puis `Kermaria.ServiceHost.exe --client on <id exact>` sans option de couche. Le fournisseur établit un tunnel IPv4 L3. `--client status` et, avec les droits prévus, `--client diagnostics` relisent l’état du service. L’acceptation de la commande ON précède l’admission effective.
3. Contrôler le pair Community, le PID/FILETIME, le CID/KID et le GUID/LUID du TAP. Vérifier successivement la règle WFP de bootstrap et la confirmation mTLS via le TAP avant le permis de données. Envoyer des données utiles dans les deux sens et comparer les empreintes reçues. Exercer les refus de certificat, de stage, de destination et de droit. [Événements de phase](OPENVPN-WINDOWS-PHASES-NATIVES-20261212.md)
4. Retirer un droit durant un transfert et relever la coupure du bail. OFF ou `--client off` ferme la connexion et permet de relever le retrait des filtres, du processus, des routes et de l’adresse appartenant au bail. Une fois le bail fermé, décocher OpenVPN depuis le Web et relire l’état désactivé. Conserver les preuves d’échec et de restitution dans le périmètre privé du banc.

## État de vérification

Sur Windows, les publications autonomes x64 des cinq composants .NET concernés et les compilations Rust nécessaires ont réussi. Les fichiers déclarés par le runtime des cinq composants sont présents. Les deux travailleurs Rust importent des bibliothèques Windows et UCRT. L’opération de rendu Windows a produit les octets attendus et refusé un GUID vide, un sous-réseau d’écoute identique au tunnel et un préfixe /31. La recette d’activation et des refus du Host passe sur fixtures, avec 170 assertions candidat et 169 standard. Les contrats du client vérifient le choix et la disponibilité sur profil provisionné, puis l’affichage du transport observé.

## Relevé des deux MSI Community signés

Source commune `b25c66e5c958e0dfffda4b4a89c99dc8d73abc1c`. Authenticode relu `Valid`. Les reçus du propriétaire attestent la chaîne `Online / ExcludeRoot / NoFlag` pour ces mêmes empreintes.

| MSI LAB-OpenVPN | SHA-256 du MSI | Fichiers dont l’identifiant MSI, le chemin et le SHA-256 ont été revérifiés | SHA-256 du worker signé |
| --- | --- | ---: | --- |
| Serveur 1.0.77 | `0161D1F015BA5F6BFA266A761D8E25B42EE4B96831620344C6A111D0D9EA5A36` | 2 396 | `5CACEF5D5137B8F3F57AD96C6E30138D2FBD802E9E5E714E48E3BA98054777B9` |
| Client 1.0.28 | `DACD37F214FFCFF6404450502201B750314823697DCB9292C36B331DC35024A8` | 1 119 | `B5ABBC81F12BA080AEA8721D7FD07B5940610AD7972224BE44A29E6BC9348FCE` |

Le marqueur LAB, les familles MSI, les états `EMPTY` et `DENY`, les services inscrits et les binaires de maintenance concordent. Les tables MSI natives confirment l’ACL du dossier serveur. Le CMS du manifeste extrait porte le même signataire que le MSI. Le mode Community est présent dans les assemblages d’admission et le contrat IPC client est identique entre WPF, superviseur et Agent. Sur les exécutables signés extraits, le serveur a rendu un profil synthétique et refusé un GUID TAP vide. Le worker client a refusé une trame d’ouverture mal formée. Ces contrôles se sont déroulés hors installation, sans accès aux bancs.

Les nouveaux contrôles de provisionnement s’exécutent séparément avec `--openvpn-provisioning-fixtures <copie locale du worker signé> <SHA-256 du reçu>`. Les ACL positives et négatives sont des descripteurs de fixture évalués par les gardes Windows du produit. Les octets effectivement contrôlés sont ceux des deux workers signés extraits. Les profils et certificats des cas de divergence sont synthétiques. Les deux modes de précontrôle ont également refusé les fichiers de fixture placés dans un dossier de l’utilisateur non élevé, puis les mêmes fichiers présentés par une jonction NTFS de fixture. Les étapes signalées étaient `runtime_config` et `base_profile`. La DACL réelle sur les futurs chemins provisionnés et la session Windows du couple signé restent à observer.

Le correctif `b70bd6a5` a été vérifié avec `--openvpn-incomplete-fixtures <dossier-fixture-local>` côté serveur et `--openvpn-incomplete-fixtures` côté client. Les deux suites passent. Elles exercent l’absence et le null explicite des objets, la bibliothèque absente ou vide, les empreintes divergentes, les fichiers publics tronqués ou du mauvais type et les métadonnées gérées manquantes, nulles ou non textuelles. La lecture des métadonnées relève du client de contrôle natif géré. Les profils TLS Password et AD gardent leur contrat d’authentification.

### Contrôle hors réseau sur les workers signés

Le 12 décembre 2026 à 22 h 20 Paris, les deux workers des MSI 1.0.77 et 1.0.28 ont reçu une trame stdio complète qui désignait un fichier texte local inerte de 1 179 648 octets nommé `openvpn.exe`. Le serveur, en mode `--community-peer-worker`, a refusé une épingle divergente par `Community package verification failed`. Avec l’épingle exacte du fichier texte, le serveur a atteint `AMD64 PE executable required`. Le worker client a rendu son refus générique. Son compteur d’octets lus concorde avec la lecture du fichier et de la trame. Les SHA-256 des workers concordent avec les reçus des MSI avant et après l’essai. Windows a rapporté `Authenticode Valid` lors du contrôle initial.

Les trois invocations sont sorties d’elles-mêmes avec le code 1 après fermeture de stdin. Les deux flux ont atteint EOF et stdout est resté vide. Le fichier et son répertoire ont pu être rouverts en lecture exclusive après chacune des sorties. Les trois PID étaient absents à la relecture. Le chemin de ces entrées s’arrête au hachage ou au format PE, avant la vérification Authenticode du fournisseur, le bind et le lancement de Community. Le test couvre la restitution des ressources de cette tentative. Les états `Held` et `Stopped` du fournisseur lancé et la restitution du tunnel restent à observer sur Windows. [Ordre des contrôles du paquet](../../../../crates/kvp-openvpn/src/windows_community_package.rs) · [Démarrage du fournisseur](../../../../crates/kvp-openvpn/src/windows_community_server.rs)
