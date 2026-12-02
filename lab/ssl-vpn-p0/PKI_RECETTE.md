# PKI de recette SSL P0

Nom serveur `vpn.ssl-p0.test`. Distribution CRL `http://192.0.2.1:8085/p0.crl` sur le réseau isolé du banc. Ces valeurs sont des paramètres de recette, à ne pas distribuer comme configuration commerciale.

La CLI existante `server/pki/Kermaria.Pki` crée la CA avec une clé ECDSA P-256 CNG machine non exportable dans `LocalMachine/My`. Elle signe le certificat d'une CSR P-256 et une CRL DER. Son registre et son audit restent nécessaires à la révocation. La clé de cette CA reste liée à la machine qui l'a créée ; prévoir sa conservation avec la machine et les états de registre et de checkpoint. La perte ou la restauration incohérente de ces éléments impose une analyse avant réémission ou renouvellement. Aucun export de clé privée n'est prévu ici.

Le script `Invoke-P0Authority.ps1` est distinct des scripts VM. Il appelle la CLI existante, exige l'élévation et un répertoire existant à ACL protégées hors dépôt. Il n'installe aucun certificat dans Root et n'ouvre aucun port HTTP. Les deux opérations `Initialize` puis `Issue` sont séparées. Toute opération interrompue laisse les éléments pour inspection.

## Construire la CLI et préparer le répertoire d'autorité

Sur la machine autorisée à héberger l'autorité, disposer de .NET 10 et du dépôt. La construction suivante produit un exécutable dépendant du runtime .NET, hors dossiers des scripts VM :

```powershell
dotnet publish .\server\pki\Kermaria.Pki\Kermaria.Pki.csproj -c Release -o C:\P0-PKI-TOOL
if ($LASTEXITCODE -ne 0) { throw 'Construction PKI échouée' }
dotnet publish .\server\pki\CrlService\CrlService.csproj -c Release -o C:\P0-CRL-TOOL
if ($LASTEXITCODE -ne 0) { throw 'Construction du service CRL échouée' }
```

L'opérateur crée un répertoire local de travail hors Git et y applique une DACL protégée ne donnant accès qu'à SYSTEM, aux administrateurs et, si nécessaire, à son identité. Le script contrôle propriétaire, héritage, règles autorisées et points de réanalyse. Les fichiers publics et le registre y sont conservés. Par exemple, après création de `C:\P0-PKI` et vérification de son ACL :

```powershell
$pki = 'C:\P0-PKI-TOOL\Kermaria.Pki.exe'
$authority = 'C:\P0-PKI'
.\lab\ssl-vpn-p0\Invoke-P0Authority.ps1 -Operation Initialize -PkiExecutable $pki `
  -AuthorityDirectory $authority -AuthorityKeyName 'Kermaria-SSL-P0-CA' -CrlHours 72
```

Une nouvelle clé CNG est créée avec le nom fourni. Un nom déjà utilisé ou une sortie déjà présente provoque un refus. Le résultat comprend `p0-root.der`, `p0.crl`, `p0-authority.json` et `p0-init-audit.jsonl`. Vérifier l'empreinte SHA-256 publique affichée et la transmettre avec la racine par un canal authentifié. La validité racine est de 365 jours, CRL de 72 heures par défaut ; le certificat serveur est de 30 jours par défaut. Les paramètres du script permettent d'ajuster les deux dernières durées.

## CSR CNG dans l'invité serveur

Dans une console PowerShell élevée de l'invité serveur, dans un répertoire de travail neuf :

```powershell
$work = 'C:\P0-CSR'
New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
$inf = @'
[Version]
Signature="$Windows NT$"
[NewRequest]
Subject = "CN=vpn.ssl-p0.test"
KeyAlgorithm = ECDSA_P256
ProviderName = "Microsoft Software Key Storage Provider"
MachineKeySet = TRUE
Exportable = FALSE
KeyUsage = 0x80
RequestType = PKCS10
'@
[IO.File]::WriteAllText("$work\server.inf", $inf, [Text.Encoding]::ASCII)
certreq.exe -new -machine "$work\server.inf" "$work\server-request.req"
if ($LASTEXITCODE -ne 0) { throw 'Création de CSR échouée ; inventorier la demande et la clé avant reprise.' }
$text = [IO.File]::ReadAllText("$work\server-request.req")
$base64 = ($text -replace '-----BEGIN (NEW )?CERTIFICATE REQUEST-----','' -replace '-----END (NEW )?CERTIFICATE REQUEST-----','' -replace '\s','')
$der = [Convert]::FromBase64String($base64)
$pem = "-----BEGIN CERTIFICATE REQUEST-----`n" + [Convert]::ToBase64String($der, 'InsertLineBreaks') + "`n-----END CERTIFICATE REQUEST-----`n"
[IO.File]::WriteAllText("$work\server.csr.pem", $pem, [Text.Encoding]::ASCII)
certutil.exe -dump "$work\server-request.req"
```

Transférer seulement `server.csr.pem` vers l'autorité et vérifier son empreinte. La signature de la CSR, le sujet exact et la courbe P-256 sont vérifiés par la CLI avant signature. Le SAN et le CDP sont construits par l'émetteur à partir des valeurs explicites du script.

```powershell
.\lab\ssl-vpn-p0\Invoke-P0Authority.ps1 -Operation Issue -PkiExecutable $pki `
  -AuthorityDirectory $authority -AuthorityKeyName 'Kermaria-SSL-P0-CA' `
  -CsrPath 'C:\P0-PKI\server.csr.pem' -CertificateDays 30
```

Copier publiquement `p0-server.pem`, `p0-root.der` et `p0.crl` sur les invités concernés. Ne pas copier le registre d'autorité vers les clients. La racine nécessite une approbation explicite et sa confiance doit être limitée aux invités de recette. Installer la racine sur le serveur et le client via les magasins appropriés uniquement dans ce périmètre et après comparaison de l'empreinte.

## Publication CRL et acceptation

Le service `server/pki/CrlService` existant valide l'émetteur, la signature, les dates et un checkpoint monotone. Après construction, sur l'invité qui possède explicitement `192.0.2.1`, l'opérateur peut le lancer en avant-plan avec les arguments suivants, adaptés aux chemins publics et à un checkpoint protégé persistant :

```powershell
& 'C:\P0-CRL-TOOL\CrlService.exe' --urls 'http://192.0.2.1:8085' `
  --Crl:Route '/p0.crl' --Crl:Path 'C:\P0-PUBLIC\p0.crl' `
  --Crl:IssuerCertificatePath 'C:\P0-PUBLIC\p0-root.der' --Crl:IssuerSha256 '<SHA256_CA>' `
  --Crl:CheckpointPath 'C:\P0-STATE\crl-checkpoint.json' --Crl:RenewWarningHours 24
```

La publication peut être hébergée sur l'invité autorité ou sur un autre invité privé avec copie contrôlée de la CRL publique. Vérifier la desserte de l'URL depuis le serveur et le client, le code HTTP et l'empreinte du contenu. Lors d'un renouvellement ou d'une révocation, transférer la nouvelle CRL et conserver l'ordre et les checkpoints. Aucune actualisation automatique n'est configurée par cette commande.

Dans l'invité serveur, après comparaison des empreintes et disponibilité de la CRL, convertir le certificat public PEM en DER puis associer la réponse à la demande :

```powershell
$certPem = [IO.File]::ReadAllText('C:\P0-CSR\p0-server.pem')
$certBase64 = ($certPem -replace '-----BEGIN CERTIFICATE-----','' -replace '-----END CERTIFICATE-----','' -replace '\s','')
[IO.File]::WriteAllBytes('C:\P0-CSR\p0-server.cer', [Convert]::FromBase64String($certBase64))
certreq.exe -accept -machine 'C:\P0-CSR\p0-server.cer'
if ($LASTEXITCODE -ne 0) { throw 'Acceptation non confirmée ; inventorier demande, certificat et clé.' }
certutil.exe -store -v My
```

Vérifier sur le certificat exact le SAN DNS, EKU serveur, CDP, validité, empreinte et association à une clé privée CNG non exportable. Vérifier ensuite que l'identité effective du service moteur peut utiliser cette clé, sans élargir les ACL au-delà de son besoin. Le certificat doit apparaître dans l'inventaire de l'assistant serveur. L'utilisation effective par le moteur, la chaîne et le téléchargement CRL restent à qualifier sur les MSI installés.

## Vérifications et limites

`Kermaria.Pki.exe verify-crl --issuer <racine.der> --issuer-sha256 <SHA256_CA> --crl <p0.crl>` vérifie la CRL locale. La suite `dotnet run --project server/pki/Kermaria.Pki/Kermaria.Pki.csproj -c Release --artifacts-path .codex/builds/ssl-p0-pki -- selftest` a réussi le 2 décembre avec des identités et clés éphémères. Elle exerce les contrats de signature, CRL et registre en fixture, sans créer la PKI P0 ni certifier le parcours `certreq` invité.

Le transport, la connectivité vers `192.0.2.1:8085`, les magasins de confiance, l'accès CNG du service et les refus sur CRL indisponible ou révoquée restent à vérifier nativement. Ne pas restaurer un ancien checkpoint de CRL ou un ancien registre après publication de nouveaux états.

## Inventaire local des pilotes

Le 2 décembre, `.codex/npcap-190-preflight-20261118/npcap-1.90.exe` est présent, SHA-256 `682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6`, signature Authenticode `Valid`, signataire Nmap Software LLC. Cette présence ne prouve pas sa licence de redistribution ou son installation sur le banc.

Le MSI officiel OpenVPN 2.7.8-I002 contenant TAP-Windows6 9.27.0 est identifié par la preuve historique `lab/evidence/openvpn-windows-dev-20261106/provenance.json`, SHA-256 `33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F`. Aucun paquet correspondant n'a été retrouvé dans l'inventaire local ciblé de `.codex` et `Releases`, et le chemin historique sous `%LOCALAPPDATA%\KermariaVPN\OpenVPNDevQual20261106` est absent. La preuve historique d'installation sur d'autres invités ne démontre pas sa disponibilité sur ce banc. Aucun téléchargement ni installation n'a été effectué pendant cet inventaire.
