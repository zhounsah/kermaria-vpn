# Installation cliente bêta 0.4.0 / 0.4.1 — parcours neuf

`Install-BetaClient.ps1` est prévu pour un poste Windows PowerShell 5.1 administrateur identifié par UUID SMBIOS, Secure Boot actif par défaut. Il exige un bundle client candidat conforme à `Common.ps1` (manifeste CMS, MSI et outil `pki/Kermaria.Pki.exe` signés), et un **répertoire de provisioning distinct**, préparé et signé par le processus d'approbation externe. Le manifeste de build de `../beta-client-0.4.0` n'est pas ce bundle CMS. Aucun assemblage ni signature ne sont réalisés ici. Le script et `Common.ps1` doivent être distribués et protégés par le processus de livraison existant ; `Common.ps1` est authentifié avant chargement.

Le parcours comporte deux commandes sur le poste : préparer la CSR, puis installer après émission administrative du certificat et remise du provisioning signé. Aucun jeton serveur n'est utilisé par ces commandes et aucune connexion VPN n'est déclenchée.

Les deux répertoires source, leurs sous-répertoires et fichiers doivent être locaux, sans points de réanalyse, possédés par SYSTEM ou Administrateurs et accessibles uniquement à ces identités ; leurs ancêtres ne doivent pas être modifiables par d'autres identités. Aucun fichier supplémentaire n'est accepté dans le provisioning. Les fichiers source restent ouverts sans partage en écriture/suppression pendant l'opération.

Le provisioning contient uniquement `manifest.json`, sa signature CMS détachée `manifest.p7s`, puis ces huit fichiers publics : `root.der`, `client.cer`, `profiles.json`, `update-config.json`, `update-pipeline.json`, `renewal-config.v1.json`, `vpn-trust.json`, `updater-trust.json`. Les certificats sont DER publics : ni PFX, ni clé privée. La clé CNG P-256 machine non exportable doit déjà exister et correspondre au certificat client ; son accès par les services reste à préparer et vérifier. Le certificat client doit avoir pour seul SAN l'URI `urn:kermaria:update:PREPRODUCTION_CANDIDATE:<organization>:<clientId>`.

**1. Préparer la demande publique.** `Prepare-BetaClientRequest.ps1` consomme un kit public à manifeste `kermaria-candidate-package-v1`, scope `PREPRODUCTION_CANDIDATE`, rôle `client-request`, signé CMS par le signataire HOME épinglé. `files` liste avec leurs SHA-256 `root.der` et tous les fichiers de publication sous `pki/`, avec `codeSigned: true` pour `Kermaria.Pki.exe` et `Kermaria.Pki.dll`. Aucun fichier non déclaré ni matériel privé n'est accepté. Le manifeste contient ce contexte supplémentaire :

```json
"rootSignedContext": {
  "schema": "kermaria-beta-client-root-context-v1",
  "scope": "PREPRODUCTION_CANDIDATE",
  "machineUuid": "<uuid-smbios-en-minuscules>",
  "organization": "<organisation>",
  "clientId": "<client-id>",
  "cngKeyName": "<nouveau-nom-de-cle-machine>",
  "rootSha256": "<sha256-der-ca>"
}
```

```powershell
.\Prepare-BetaClientRequest.ps1 -BundleDirectory '<kit-pki-public-signe>' `
  -ExpectedMachineUuid '<uuid>' -TrustedCodeSignerThumbprint '<empreinte-sha1-signataire-HOME>' `
  -RootSha256 '<empreinte-sha256-der-ca>' -OutputDirectory '<nouveau-repertoire-local-protege>'
```

La commande refuse une clé, une CSR ou un répertoire de sortie existants. Après vérification UUID, administrateur, Secure Boot, signatures et contexte, elle appelle uniquement `Kermaria.Pki.exe csr` avec CN égal au `clientId` et SAN URI candidat lié à l'organisation. Elle ne crée pas de CA. Elle produit `client.csr.pem` et `client-request.json` de schéma `kermaria-beta-client-request-v1` : UUID de demande et de machine, client, organisation, CSR DER Base64 et SHA-256, nom de clé CNG et étiquette `CNG_MACHINE_KEY_NAME_ONLY`. Aucune clé privée n'est exportée. Soumettre le JSON public à l'administrateur ; celui-ci vérifie la CSR, émet le certificat, approuve l'enrôlement et remet le provisioning signé correspondant. Le JSON est un transport public, pas une preuve d'approbation serveur. Les traces sont conservées ; en cas d'échec de création, le CLI PKI existant peut supprimer sa propre clé et sa CSR nouvellement créées. Le script ne réessaie pas et n'effectue pas de nettoyage.

**2. Installer le bundle approuvé.** Utiliser le même nom de clé dans le provisioning ci-dessous, avec le certificat émis pour sa CSR. La préparation et l'installation utilisent des répertoires distincts.

Forme de `manifest.json` ; les valeurs entre chevrons sont à remplacer par les valeurs approuvées et ne sont pas des valeurs fonctionnelles :

```json
{
  "schema": "kermaria-beta-client-provisioning-v1",
  "scope": "PREPRODUCTION_CANDIDATE",
  "machineUuid": "<uuid-smbios-en-minuscules>",
  "cngKeyName": "<nom-cle-machine-existante>",
  "rootSha256": "<sha256-der-ca>",
  "clientSha256": "<sha256-der-client>",
  "crlUrl": "http://<point-de-distribution-exact>",
  "msiSha256": "<sha256-msi-authentifie>",
  "productCode": "{<product-code-msi>}",
  "productVersion": "0.4.0",
  "files": [
    {"path":"root.der","sha256":"<sha256>"},
    {"path":"client.cer","sha256":"<sha256>"},
    {"path":"profiles.json","sha256":"<sha256>"},
    {"path":"update-config.json","sha256":"<sha256>"},
    {"path":"update-pipeline.json","sha256":"<sha256>"},
    {"path":"renewal-config.v1.json","sha256":"<sha256>"},
    {"path":"vpn-trust.json","sha256":"<sha256>"},
    {"path":"updater-trust.json","sha256":"<sha256>"}
  ]
}
```

Le champ facultatif `secureBootPolicy` du manifeste de provisioning **signé CMS** vaut par défaut `REQUIRE_ENABLED` ; cette valeur peut aussi être indiquée explicitement. Pour la machine expressément approuvée et liée par son UUID au manifeste signé, `"secureBootPolicy": "ALLOW_EXISTING_DISABLED"` autorise l’installation lorsque `Confirm-SecureBootUEFI` constate explicitement `false`. L’UUID réel, l’UUID attendu et celui du manifeste doivent correspondre. Toute erreur de lecture, valeur indéterminée ou politique inconnue est refusée. Ce contrôle intervient après authentification CMS et validation du manifeste, avant toute mutation ; aucune protection ni stratégie de groupe n’est modifiée. L’exception concerne uniquement l’installation : `Prepare-BetaClientRequest.ps1` conserve son exigence Secure Boot actif.

Le profil doit respecter `L3ActiveSession.cs` : `Mode` vaut `ACTIVE_CANDIDATE`, `Profiles` contient un seul profil et ses propriétés sont en PascalCase, avec `DeploymentScope` à `PREPRODUCTION_CANDIDATE`. La version 0.4.0 est la base sans Gateway : elle refuse même la propriété `NetworkAccessEndpoint` avec une valeur nulle. La future 0.4.1 peut omettre cette propriété, la fixer à `null`, ou fournir un endpoint HTTPS sur la même origine que l'updater, avec le chemin exact `/machine/v1/network-access/grant` et la requête exacte `?clientId=<clientId>&gateway=0` ; le `clientId` est celui de `update-config.json`. Le manifeste CMS doit alors indiquer `productVersion: "0.4.1"` et le hash ainsi que le ProductCode précis du MSI 0.4.1 effectivement approuvé. L'installateur vérifie dans la table des fichiers du MSI et après installation la présence de `service/Kermaria.NetworkAccess.dll`. Aucun MSI 0.4.1 n'est créé ou qualifié par ce changement.

Pour Gateway, `metadataPublicKey` de l'updater et `catalogPublicKey` du pipeline doivent être identiques : le client vérifie les droits réseau avec la première et le serveur source lie sa clé de signature à la seconde. Les clés sont des SPKI publics fournis par le provisioning signé ; le précontrôle vérifie leur encodage DER P-256 canonique et leur égalité, sans vérifier mathématiquement le point ni démontrer la configuration du serveur. Les CLI updater effectuent leur propre import cryptographique. Aucun préfixe de ressource n'est embarqué dans le profil : les droits et préfixes viennent du grant signé. La paire IPv4 privée /30 du tunnel demeure celle exigée par le contrat L3 existant.

Les configurations updater suivent `UpdateServiceConfiguration`, `PipelineConfiguration` et `UpdateRenewal`. Les deux fichiers de confiance ont la forme `CandidateTrust` en camelCase, même CA épinglée et même URL CRL ; leurs chemins `checkpointDirectory` sont respectivement `%ProgramData%\KermariaVPN\BetaClientInstall\VpnCrl` et `%ProgramData%\KermariaVPN\BetaClientInstall\UpdaterCrl`, sous forme de chemins absolus effectivement développés dans les fichiers JSON.

Invocation après fourniture des éléments approuvés, sans valeurs par défaut d'infrastructure :

```powershell
.\Install-BetaClient.ps1 -BundleDirectory '<chemin-client>' -ProvisioningDirectory '<chemin-provisioning>' `
  -ExpectedMachineUuid '<uuid>' -TrustedCodeSignerThumbprint '<empreinte-sha1-signataire-code>' `
  -TrustedProvisioningSignerThumbprint '<empreinte-sha1-signataire-provisioning>' `
  -RootSha256 '<empreinte-sha256-der-ca>' -ImportPublicRoot
```

Après précontrôle sans modification de la machine, `bootstrap-accept` vérifie la liaison CNG et la CRL fraîche, puis associe le certificat. Si la CA publique est déjà dans `LocalMachine\Root` avec le SHA-256 épinglé **et le même DER octet par octet**, elle est conservée sans import et l'audit inscrit `root_already_trusted`. Le magasin est ouvert en lecture seule ; aucune propriété de certificat, ACL ou appartenance de groupe n'est modifiée pour cette lecture. Une CA archivée ou un même sujet avec un autre DER est refusé. Les autres CA du domaine restent sans effet sur ce contrôle. Si la CA épinglée est absente, `-ImportPublicRoot` est requis pour l'ajouter ; ce commutateur peut être omis lorsqu'elle est déjà exactement approuvée. Le contrôle du magasin est renouvelé juste avant cette décision.

Le MSI est installé avec journal, les six configurations sont posées par fichiers temporaires et renommage sans écrasement, les trois journaux updater sont initialisés une seule fois, puis les services sont démarrés. Le tunnel n'est pas demandé. Un code MSI autre que `0`, y compris une demande de redémarrage, interrompt la procédure.

L'installation refuse tout répertoire applicatif, produit, service ou certificat client déjà présent et toute propriété ambiguë ; seule la CA publique exacte déjà approuvée est acceptée. Après une interruption ou un échec d'installation, les fichiers, journaux, certificats et clés sont conservés ; aucune reprise ni suppression automatique n'est effectuée. Inspecter les traces et établir explicitement la propriété de l'état avant une nouvelle opération, en préservant les journaux anti-rejeu. L'enrôlement serveur reste nécessaire et une connexion n'est jamais déduite de l'installation ou du démarrage des services.

Tests locaux sans installation ni clé : `powershell.exe -NoProfile -File .\server\candidate-package\tests\BetaClient.Tests.ps1`. Ils ne constituent pas une qualification native de l'installation, de la CRL, de l'accès à la clé sous SYSTEM ou de la connectivité.

Le client 0.4.2 ajoute la propriété facultative DnsServers au profil Gateway. Sa liste explicite de DNS IPv4 (8 au plus) est fournie par le provisioning signé ; elle ne contient aucune valeur d’infrastructure par défaut. Le client vérifie à chaque renouvellement que chaque DNS appartient aux préfixes du grant signé. Il attend une adresse Preferred, configure les DNS uniquement sur sa carte Wintun, sans inscription DNS dynamique, puis retire ses DNS avant son adresse à la déconnexion. Une modification extérieure ambiguë bloque le nettoyage. Les interfaces physiques et NRPT ne sont pas modifiées.

