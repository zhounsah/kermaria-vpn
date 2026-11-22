# MSI serveur 1.0.27 avec passerelles natives

- Commit source `b9be4948bbcf863f722a0e44a71442824955a00c`.
- Artefact `Kermaria-VPN-Server-1.0.27-x64.msi`, SHA-256 `53EE8C79EDF9B4A6CB07246DEE69CA2B0128579408880981837CCD35389CF9A2`. Authenticode `Valid` avec le certificat interne.
- Lecture hors ligne des tables Windows Installer et extraction des quatre cabinets avec 7-Zip. Les 1 939 fichiers du manifeste correspondent aux octets du MSI. Le dossier `native-gateway` contient 430 fichiers, dont l’hôte, les fournisseurs RRAS et WireGuard, la politique WFP, la sonde RRAS et la DLL WireGuardNT 1.1 avec sa licence.
- Signature CMS du manifeste validée avec le même signataire que le MSI. Signatures des composants principaux extraits validées, dont la signature éditeur de `wireguard.dll`.
- `ServiceInstall` contient uniquement `KermariaVpnServerManagement`, en démarrage manuel. Aucun fichier de provisionnement de la passerelle n’est inclus. Le manifeste indique `EMPTY`, `DENY` et une activation manuelle du module natif.
- Audit des valeurs connues sur les 430 fichiers du module. Les 26 correspondances relevées se trouvent dans les tables Authenticode de 13 fichiers signés. La signature interne destine ce build à la qualification interne.

## Contrôles exécutés

- `dotnet run -c Release` sur `Host.Tests.csproj` (64 contrôles), `Transport.Tests.csproj` (79 contrôles) et `WireGuardBackend.Tests.csproj` (12 contrôles). La suite `Kermaria.NativeGateway.Policy.Tests.csproj` a également réussi.
- Avec `enabledProtocols` limité à `ikev2`, les tests de l’hôte font passer la demande IKEv2 au fournisseur injecté et vérifient que les deux autres demandes sont refusées avant l’ouverture du bail. Ils vérifient la stabilité de l’empreinte du journal entre les sélections.
- Pour activer WireGuard plus tard en conservant la même baseline, déclarer dès le provisionnement ses réservations réseau, son port et le chemin privé prévu pour la DLL avec son empreinte. Le fichier lui-même est vérifié et chargé uniquement lorsque WireGuard est autorisé.
- Le MSI est un candidat de qualification. Aucune installation ni session VPN n’a été exécutée pour ce build. La connexion gérée exige un courtier Kerberos/mTLS configuré séparément. La recette native IKEv2 reste la première à effectuer sur un banc autorisé.
