# Client Windows PROD_STANDBY

Le MSI x64 installe uniquement l'application WPF passive dans `Program Files\Kermaria VPN Client PROD_STANDBY` et son raccourci dans le menu Démarrer. Il n'installe aucun service, updater, pilote, profil, certificat ou règle réseau. Le binaire WPF ne contient pas de commande de connexion ni de dépendance vers l'agent LAB_ONLY. L'interface présente explicitement « VPN désactivé » ; elle ne mesure pas l'état d'un moteur VPN.

`Build-SignedClient.ps1` publie l'application avec son runtime Windows Desktop, réutilise la feuille de styles WPF du client existant, signe l'EXE et la DLL avec le certificat Code Signing indiqué, construit et signe le MSI WiX 5, puis produit un manifeste SHA-256. Le certificat n'est lu que dans le magasin Windows ; sa clé privée n'est pas exportée. La signature et le manifeste sont liés aux octets finaux du package. Construire depuis un commit suivi propre et un répertoire de sortie neuf.

## Installation autorisée sur une cible distincte

Avant toute installation : comparer le SHA-256 du MSI au manifeste, vérifier `Get-AuthenticodeSignature` sur le MSI et les deux binaires signés, la chaîne Code Signing avec révocation active, l'absence de produit client PROD_STANDBY préexistant et un retour arrière disponible. Relever services, routes, DNS et périphériques réseau avant l'essai. Sur un poste réel, obtenir le GO propre à ce poste.

```powershell
$msi = 'C:\chemin\Kermaria-VPN-Client-PROD-STANDBY-0.1.0.msi'
$log = 'C:\chemin\install-prod-standby.log'
$process = Start-Process msiexec.exe -ArgumentList @('/i', ('"' + $msi + '"'), '/qn', '/norestart', '/l*v', ('"' + $log + '"')) -Wait -PassThru
if ($process.ExitCode -ne 0) { throw "Installation MSI échouée : $($process.ExitCode)" }
```

Après installation : contrôler l'unique produit MSI, le raccourci, l'EXE signé, l'ouverture WPF en session interactive et l'absence de nouveau service, pilote Kermaria, route ou changement DNS. Un redémarrage Windows sur VM de qualification doit conserver ces états.

## Désinstallation et retour arrière

Fermer la fenêtre WPF, puis désinstaller avec le même MSI conservé :

```powershell
$log = 'C:\chemin\uninstall-prod-standby.log'
$process = Start-Process msiexec.exe -ArgumentList @('/x', ('"' + $msi + '"'), '/qn', '/norestart', '/l*v', ('"' + $log + '"')) -Wait -PassThru
if ($process.ExitCode -ne 0) { throw "Désinstallation MSI échouée : $($process.ExitCode)" }
```

Vérifier la disparition du produit, du raccourci et du répertoire d'installation ; comparer les services, pilotes, routes et DNS à l'état initial. Sur VM de qualification, restaurer en plus le checkpoint exact puis vérifier le baseline invité. Le retrait de ce MSI n'est pas une opération de rollback de la connexion VPN existante : celle-ci n'est pas modifiée par le package.
