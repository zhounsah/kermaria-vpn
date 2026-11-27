# Kermaria VPN {{VERSION}} — installation vide

L’installation logicielle est indépendante de l’autorisation du VPN. Elle ne demande ni reçu de bascule production, ni appartenance à un domaine, ni profil ou certificat VPN. Les droits administrateur locaux sont nécessaires pour les services Windows. Aucun hub, organisation, route, DNS, pool IP, VLAN, ACL métier, certificat privé ou profil n’est créé.

## Vérifier la livraison

Obtenir le pin SHA-256 du certificat de l’éditeur depuis un canal approuvé, puis utiliser un vérificateur provenant du dépôt ou d’un canal de confiance :

```powershell
./Verify-Release.ps1 -Directory $releaseDirectory -ExpectedSignerCertificateSha256 $trustedSignerSha256
```

Le manifeste CMS couvre paquets, instructions et outils ; SHA256SUMS.txt couvre les deux paquets. Signatures, chaîne Code Signing et révocation restent vérifiées. Aucune autorité de confiance n’est installée automatiquement. La signature actuelle utilise une PKI interne de qualification ; la confiance dans cet éditeur relève du déploiement, indépendamment d’un domaine Windows. Lire QUALIFICATION.md pour la portée des essais et la diffusion publique.

## Client Windows x64 compatible, build 22000 minimum

Fichier : `Kermaria-VPN-Client-{{VERSION}}-x64.msi`. Double-clic avec élévation Windows, ou déploiement administrateur standard :

```powershell
msiexec.exe /i "Kermaria-VPN-Client-{{VERSION}}-x64.msi" /qn /norestart /l*v client-install.log
```

Aucun paramètre KVPRECEIPT n’est requis. Windows 11 x64 et Windows Server 2025 x64 sont acceptés par le contrôle de plateforme ; la qualification native de ces OS reste distinguée dans QUALIFICATION.md.

Les binaires sont installés sous `%ProgramFiles%\Kermaria VPN\Client`. Les services `KermariaVpnClientService`, `KermariaVpnClientPolicy`, `KermariaVpnClientTrayManager` et `KermariaVpnClientTunnel` sont manuels et arrêtés. L’updater reste désactivé et non qualifié pour activation. Aucun lancement à l’ouverture de session ni connexion automatique n’est ajouté. Le raccourci est dans **Kermaria VPN / Client**.

La configuration canonique utilise `%ProgramData%\KermariaVPN\Client`. Pour une mise à jour manuelle par MSI d’un client de la même famille, l’assistant propose de conserver les profils et réglages VPN ou de les réinitialiser. La remise à zéro efface aussi les connexions Ethernet mémorisées par le compte Windows qui lance le MSI. Elle conserve les autorisations Windows et les connexions mémorisées par les autres comptes. Une désinstallation ordinaire conserve les données et la réparation Windows Installer ne donne aucun droit réseau.

L’option **Rétablir mon accès Windows si nécessaire et démarrer les services du client** démarre les services locaux pendant l’installation. Si l’autorisation locale est absente, le MSI la crée pour le compte Windows qui exécute l’installation. Une autorisation existante reste en place. L’usage normal du client avec un compte autorisé se fait ensuite avec le jeton Windows standard. L’accès à un serveur VPN dépend toujours de son propre contrôle d’admission.

## Serveur Windows Server 2025 x64

Fichier : `Kermaria-VPN-Server-{{VERSION}}-x64.zip`, bundle autonome avec manifeste CMS et composants signés. PowerShell 7.2 minimum. Après vérification et extraction contrôlée, appeler `install/Install-EmptyServer.ps1` avec `-Operation Validate`, puis `-Operation Install`, et les paramètres `-Bundle`, `-ExpectedCommit {{SOURCE_COMMIT}}`, `-ExpectedSignerCertificateSha256`, `-ReleaseDirectory`, `-DataDirectory`, `-ManagementUrl` choisis pour le déploiement. Aucun OwnerApproval n’est requis.

Le service de console est manuel et arrêté. La gestion demande une URL loopback explicite ; aucun port de banc n’est un défaut produit. La release doit être neuve, les données séparées et absentes ou vides. `-PreserveExistingData` permet une réutilisation explicitement choisie pour maintenance ; elle n’est pas annoncée comme une configuration vierge. Un service existant n’est pas remplacé. L’administrateur initialise ensuite son accès et configure les modules.

## Paramétrage et activation

L’administrateur choisit identités, fournisseurs PKI, profils, points de connexion, politiques, ACL, plans IP, routes, DNS et automatismes. Identités, certificats, chaînes, signatures, révocations, droits et anti-rejeu restent vérifiés pour toute ouverture VPN. Sans configuration valide et admission autorisée : aucun tunnel et aucun trafic VPN. Un service Running ne prouve aucune connexion.

Le déploiement ne retire ni ne reconfigure SoftEther, RRAS, IIS ou les autres logiciels. Aucun reset de politique, clé, révocation ou journal anti-rejeu n’est une procédure de configuration ou de réparation.
En mode silencieux, précisez `KERMARIA_CLIENT_CONFIG=KEEP` pour conserver les données, ou `KERMARIA_CLIENT_CONFIG=RESET` pour effacer les profils et les réglages VPN locaux. `KERMARIA_REUSE_DATA=1` reste accepté pour la conservation. L’option d’accès local et de démarrage est disponible avec `KERMARIA_ENABLE_CLIENT_ACCESS=1` depuis le compte Windows auquel elle est destinée. La réinitialisation préserve les éléments de confiance, de révocation et de mise à jour. En cas d’échec de l’installation, Windows Installer restaure les profils et réglages déplacés pendant la transaction.
