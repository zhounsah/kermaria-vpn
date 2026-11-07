# Package Windows `PROD_STANDBY`

Le service `KermariaVpnControlApiProdStandby` utilise `--service-prod-standby`, le port local `127.0.0.1:5089` et les racines dédiées `C:\Program Files\KermariaVPNProdStandby` et `C:\ProgramData\KermariaVPNProdStandby`. Il n'expose que la santé, les capacités en lecture, l'audit et la console passive. L'accès HTTP exige l'authentification Windows d'un membre du groupe local Administrateurs. Aucun tunnel, provider, routage ou endpoint machine n'est activé.

## Assemblage et signature

1. Publier `Kermaria.ControlApi` pour `win-x64` autonome dans un dossier neuf. Vérifier que `wwwroot-prod-standby` contient `index.html`, `standby.js` et `standby.css`.
2. **Avant l'assemblage destiné à SRV-25 original**, signer les `.exe`, `.dll` propres au produit et les copies de scripts d'installation avec un certificat de signature de code autorisé, à clé privée disponible et chaîne Windows approuvée. `Sign-Artifacts.ps1 -CertificatePath 'Cert:\CurrentUser\My\<empreinte>' -ArtifactPath <liste_de_fichiers>` refuse un certificat absent, expiré, sans EKU Code Signing ou sans révocation vérifiable. Le paramètre `-TimestampServer <service_autorisé>` est facultatif. Il ne crée ni certificat ni autorité et n'exporte pas la clé privée. Contrôler ensuite `Get-AuthenticodeSignature` et la chaîne sur la cible.
3. Exécuter `Build-Package.ps1 -PublishDirectory <dossier_publié> -OutputDirectory <sortie_neuve> -Version <version> -Revision <commit>`. Le ZIP et le manifeste contiennent les empreintes de tous les fichiers. Toute signature effectuée après cette étape invalide les empreintes : reconstruire alors le package et son manifeste.

La candidate V2-04 signée et qualifiée sur le clone est `KermariaVPN-ProdStandby-0.1.0-1850f2bd-signed.zip` (SHA-256 `136066B642FE47A5CF3BBF76DD292CA2B2D45786D028E3F426DF83A81BA58418`) avec manifeste `KermariaVPN-ProdStandby-0.1.0-1850f2bd-signed.manifest.json` (SHA-256 `CCFE2D918D91D8F2FF5F53E76642071629B0E01B75CA7FE072B3BF4DA9BDC453`). Les exécutables produit et les cinq scripts sont signés par `77931DA59EA5084AA8538C084B816C2CBFEEA034` ; l'archive ZIP elle-même est vérifiée par son SHA-256 et son manifeste, elle n'est pas un objet Authenticode. Les signatures ne sont pas horodatées : elles ne donnent pas de garantie de validité après l'expiration du certificat le 3 novembre 2027. Artefacts hors dépôt sous `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-04-package` et scripts signés dans `mission-v2-04-signed-scripts` au même niveau. Preuves natives sous `mission-v2-04-evidence`.

## Installation, vérification et retour

Dans une session administrateur élevée de la cible autorisée, avec `Common.ps1` à côté des scripts :

```powershell
.\Install-ProdStandby.ps1 -PackageZip <zip> -ManifestPath <manifest.json> -ExpectedSha256 <sha256_du_zip>
Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiProdStandby'"
Invoke-RestMethod 'http://127.0.0.1:5089/api/v1/health' -UseDefaultCredentials
.\Uninstall-ProdStandby.ps1 -AuditExportPath <chemin_hors_racines_du_service>
```

L'installateur refuse un port occupé, un service ou une racine déjà présents et un paquet dont un fichier diverge du manifeste. Il crée le service sous `LocalSystem`, en démarrage automatique différé avec deux reprises SCM bornées. Le désinstalleur vérifie l'image possédée, exporte et empreinte l'audit, puis retire le service et ses deux racines. Le retour complet d'une VM nécessite en plus une sauvegarde restaurable et un essai de restauration isolé ; la mission V2-03 l'a exercé sur le clone uniquement.

**Prévol SRV-25 original au 7 novembre 2026 : NO-GO installation.** La session `HOME\zhounsah` possède les droits administrateur et le port 5089 est libre ; aucun service Kermaria PROD_STANDBY n'est présent. La racine de la CA est approuvée, mais la vérification en ligne de la révocation du signataire renvoie `RevocationStatusUnknown` et `OfflineRevocation`. Il faut rendre les CRL base et delta actuelles disponibles sur l'original par une voie PKI autorisée, puis obtenir une chaîne Code Signing valide sans ignorer la révocation. La réussite d'un job Veeam vers un dépôt S3 hors SRV-02 ne prouve pas un point exact pour cette VM : identifier une sauvegarde récente de SRV-25 sur dépôt hors hôte et démontrer sa restauration sur une copie isolée. Vérifier de nouveau service, port, signatures, droits et état des services existants juste avant l'opération autorisée. Conserver les empreintes ci-dessus et le journal d'audit exporté hors des racines à supprimer ; en cas d'échec, arrêter et désinstaller le service avec le script ci-dessus, puis restaurer la VM originale depuis le point qualifié selon la procédure Hyper-V/Veeam approuvée. Aucune installation sur l'original n'a été effectuée en V2-04.
