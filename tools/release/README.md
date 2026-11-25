# Publication locale canonique

`Publish-KermariaRelease.ps1` conserve le couple vérifié et son manifeste signé dans `<ReleaseRoot>/Archives/Ensembles/Kermaria VPN <Version>/`. Les paquets sont accessibles dans `<ReleaseRoot>/Client/<Version>/Qualification/` et `<ReleaseRoot>/Serveur/<Version>/Qualification/`. Le MSI serveur publié individuellement par `Build-Msi.ps1 -Publish` va dans `<ReleaseRoot>/Serveur/<Version>/` avec ses fichiers SHA‑256 et de provenance.

`ReleaseRoot` désigne le dossier `Releases` de la racine officielle. Les paquets du couple conservent leurs octets, leurs signatures et le statut de qualification `PRODUCTION_NO_GO`.

À partir du MSI serveur 1.0.34, Windows Installer arrête les services Kermaria rattachés à l’installation, vérifie les fichiers copiés, puis met à jour les empreintes attendues par un moteur déjà provisionné. La mise à niveau vérifie le paquet signé et conserve la politique et les journaux anti-rejeu. En cas de retour arrière, elle restaure les empreintes précédentes avec les anciens fichiers et tente de relancer les services qui étaient actifs. Après une mise à niveau réussie, ouvrez la console de gestion et démarrez le moteur. Le gestionnaire de services Windows peut également démarrer le moteur une fois la gestion ouverte.

En maintenance hors ligne avec les deux services Kermaria arrêtés, le binaire de gestion signé prend également en charge `--refresh-engine-package "<motif>"` sous LocalSystem. Cette opération journalisée prépare le démarrage et conserve les clés, politiques et journaux anti-rejeu existants.

```powershell
./tools/release/Publish-KermariaRelease.ps1 `
  -Version $version -ClientDirectory $clientBuildDirectory -ServerBundle $serverBundle `
  -ExpectedSourceCommit $sourceCommit `
  -ExpectedClientSha256 $clientSha256 -ExpectedClientManifestSha256 $clientBuildManifestSha256 `
  -ExpectedServerSha256 $serverSha256 `
  -ExpectedSignerCertificateSha256 $trustedSignerSha256 `
  -CodeSigningCertificatePath $authorizedSigningCertificatePath `
  -QualificationRecord $reviewedQualificationJson -SourceRoot $sourceWorktree `
  -ReleaseRoot (Join-Path $officialRepositoryRoot 'Releases')
```

Les empreintes et le certificat proviennent d'une revue indépendante des entrées. Le manifeste de build client externe, non signé, doit lui aussi être épinglé depuis cette revue ; la signature du MSI seule n'authentifie pas ses métadonnées de build. La clé reste dans son fournisseur Windows ; aucun export. Chaîne Code Signing et révocation Online/EntireChain obligatoires pour MSI, manifeste serveur et manifeste de livraison. Les versions et commits du couple, sources et payload client, archive complète serveur, chemins commerciaux et preuves hachées sont contrôlés avant création de sortie. Le chemin de sortie est obligatoirement `Releases` sous la racine déterminée par le répertoire Git commun du worktree.

Le manifeste signé lie les paquets, instructions, décisions et scripts de vérification. `SHA256SUMS.txt` contient les deux paquets ; ces sommes sont elles-mêmes couvertes par le CMS. Le script distribué requiert un pin de certificat obtenu indépendamment. Le hash du publisher est inclus pour traçabilité. Il n'existe aucun reçu d'admission dans la livraison.

Une publication existante identique est revérifiée et conservée. Toute différence est refusée ; jamais de remplacement/suppression. La publication passe par un répertoire frère neuf, vérifié avant renommage atomique sous mutex. Un staging en échec est conservé pour diagnostic. Aucun build historique, fichier de données ou WIP de main n'est déplacé ou supprimé. Le script accepte les versions appariées suivantes utilisant les mêmes contrats ; la levée du NO_GO requiert une évolution revue des contrats et des preuves, pas un commutateur.

```powershell
./tools/release/Verify-Release.ps1 -Directory $releaseDirectory `
  -ExpectedSignerCertificateSha256 $trustedSignerSha256 -SourceRoot $sourceWorktree
./tools/release/Test-ReleasePublishing.ps1 -ReleaseDirectory $releaseDirectory `
  -ExpectedSignerCertificateSha256 $trustedSignerSha256 -SourceRoot $sourceWorktree `
  -FreshTestRoot $freshProjectLocalTestDirectory
```

La seconde commande vérifie le vrai ensemble signé, le refus d'une revendication production, celui d'un mauvais signataire et la détection d'instructions signées altérées. Elle conserve sa petite fixture, sans modifier la livraison. `-SourceRoot` est réservé à la vérification de provenance avec les sources ; la vérification autonome de distribution n'en a pas besoin. Aucun test n'installe le produit ni ne configure le réseau.
