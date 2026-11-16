# Kermaria VPN {{VERSION}} — installation

**État : PRODUCTION_NO_GO.** Les noms commerciaux des fichiers ne constituent pas une autorisation de production. Lire QUALIFICATION.md avant toute installation. Les paquets conservent intégralement leurs contrôles et leur statut interne. Aucun profil, certificat privé, politique de données, reçu de production ou objet réseau n'est fourni.

## Vérification préalable

Windows x64 et PowerShell 7.2 minimum pour les scripts. Obtenir l'empreinte SHA-256 du certificat de signature depuis un canal de confiance indépendant, puis vérifier le manifeste CMS, les fichiers et les signatures :

```powershell
./Verify-Release.ps1 -Directory $releaseDirectory -ExpectedSignerCertificateSha256 $trustedSignerSha256
```

Le script doit lui-même provenir du dépôt ou d'un canal approuvé. Le pin ne doit pas être accepté à partir du seul fichier qu'il est censé authentifier. La vérification exige une chaîne de signature de code valide et la révocation Online/EntireChain. La PKI actuelle est interne ; ne pas ajouter une racine inconnue pour faire passer le contrôle. `-RequireProduction` refuse cette livraison. SHA256SUMS.txt couvre les deux paquets ; le manifeste signé couvre aussi les instructions et le vérificateur.

## Client Windows 11 x64

Fichier : `Kermaria-VPN-Client-{{VERSION}}-x64.msi`. Cible binaire `%ProgramFiles%\Kermaria VPN\Client`, nouvelles données `%ProgramData%\KermariaVPN\Client`. Les chemins de données existants sont conservés jusqu'à une migration qualifiée. L'updater reste désactivé.

Le MSI exige un reçu de production indépendant, protégé, haché et lié à la machine et au paquet. Aucun reçu n'est fourni ni généré par la publication. Lancer uniquement dans une fenêtre et sur une cible autorisées avec les propriétés `KVPRECEIPT` et `KVPRECEIPTSHA256` approuvées. L'absence de reçu valide doit bloquer avant modification. Windows 11, upgrade et maintenance MSI doivent être qualifiés avant utilisation de production ; une preuve Server 2025 ne les remplace pas.

## Serveur Windows Server 2025 x64

Fichier : `Kermaria-VPN-Server-{{VERSION}}-x64.zip`. Bundle autonome .NET, composants signés et manifeste CMS interne. Le ZIP est un conteneur, pas un MSI. Chemins commerciaux : `%ProgramFiles%\Kermaria VPN\Server` et `%ProgramData%\KermariaVPN\Server` ; les chemins réels sont fournis explicitement à l'installateur.

Après vérification, extraire dans un répertoire neuf contrôlé et appeler `install/Install-EmptyServer.ps1` d'abord avec `-Operation Validate`, puis `-Operation Install` seulement si l'approbation distincte d'installation vide est valide. Fournir `-Bundle`, `-ExpectedCommit {{SOURCE_COMMIT}}`, `-ExpectedSignerCertificateSha256`, `-OwnerApproval`, `-OwnerApprovalSha256`, `-ReleaseDirectory`, `-DataDirectory` et `-ManagementUrl` avec les valeurs approuvées. La gestion impose un endpoint loopback explicite. Le service Manual/LocalSystem est enregistré arrêté ; l'administrateur initialise ensuite explicitement son accès. Une installation vide n'autorise aucun tunnel.

L'installateur refuse de remplacer un service existant. Se reporter à QUALIFICATION.md pour les opérations et paquets réellement testés. Un arrêt/retrait manuel d'un service attribué suivi d'une installation dans un répertoire neuf ne constitue pas une fonction d'upgrade ou de réparation automatique.

## Coexistence et données

Ne pas arrêter, retirer ni reconfigurer SoftEther, RRAS, IIS ou les services d'autres logiciels. Inventorier les listeners, routes, DNS, interfaces, MSI et services avant intervention ; vérifier un retour arrière compatible. Les ports de transport restent administrables ; aucun port occupé ne doit être libéré par cet installateur et aucun repli automatique n'est autorisé. La coexistence native sur un clone représentatif reste à qualifier. Préserver certificats, profils, clés, politiques, révocations, journaux anti-rejeu et historiques. Aucun reset de ces états n'est une procédure de réparation.
