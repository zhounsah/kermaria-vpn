# Package Windows `PROD_STANDBY`

Le service `KermariaVpnControlApiProdStandby` utilise `--service-prod-standby`, le port local `127.0.0.1:5089` et les racines dédiées `C:\Program Files\KermariaVPNProdStandby` et `C:\ProgramData\KermariaVPNProdStandby`. Il n'expose que la santé, les capacités en lecture, l'audit et la console passive. L'accès HTTP exige l'authentification Windows d'un membre du groupe local Administrateurs. Aucun tunnel, provider, routage ou endpoint machine n'est activé.

## Assemblage et signature

1. Publier `Kermaria.ControlApi` pour `win-x64` autonome dans un dossier neuf. Vérifier que `wwwroot-prod-standby` contient `index.html`, `standby.js` et `standby.css`.
2. **Avant l'assemblage destiné à SRV-25 original**, signer les `.exe`, `.dll` et copies de scripts d'installation avec un certificat de signature de code explicitement autorisé, à clé privée disponible et chaîne Windows approuvée. `Sign-Artifacts.ps1 -CertificatePath 'Cert:\LocalMachine\My\<empreinte>' -ArtifactPath <liste_de_fichiers> -TimestampServer <service_autorisé>` refuse un certificat absent, expiré ou sans EKU Code Signing. Il ne crée ni certificat ni autorité. Contrôler ensuite `Get-AuthenticodeSignature` et la chaîne sur la cible.
3. Exécuter `Build-Package.ps1 -PublishDirectory <dossier_publié> -OutputDirectory <sortie_neuve> -Version <version> -Revision <commit>`. Le ZIP et le manifeste contiennent les empreintes de tous les fichiers. Toute signature effectuée après cette étape invalide les empreintes : reconstruire alors le package et son manifeste.

La candidate V2-03 qualifiée sur le clone est **non signée** ; son empreinte ZIP est `85EC11A09D5E024661323D3ECC7B9C1A5C9161686AD64FFE6142760F6E402FB4`. Sa qualification native ne l'autorise pas sur SRV-25 original.

## Installation, vérification et retour

Dans une session administrateur élevée de la cible autorisée, avec `Common.ps1` à côté des scripts :

```powershell
.\Install-ProdStandby.ps1 -PackageZip <zip> -ManifestPath <manifest.json> -ExpectedSha256 <sha256_du_zip>
Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiProdStandby'"
Invoke-RestMethod 'http://127.0.0.1:5089/api/v1/health' -UseDefaultCredentials
.\Uninstall-ProdStandby.ps1 -AuditExportPath <chemin_hors_racines_du_service>
```

L'installateur refuse un port occupé, un service ou une racine déjà présents et un paquet dont un fichier diverge du manifeste. Il crée le service sous `LocalSystem`, en démarrage automatique différé avec deux reprises SCM bornées. Le désinstalleur vérifie l'image possédée, exporte et empreinte l'audit, puis retire le service et ses deux racines. Le retour complet d'une VM nécessite en plus une sauvegarde restaurable et un essai de restauration isolé ; la mission V2-03 l'a exercé sur le clone uniquement.
