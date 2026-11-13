# Client natif géré — code prêt pour intégration API et packaging parent

## Chemins exacts du build 0.7.0-r2 à réutiliser pour 0.7.1

```powershell
$WixExe = 'C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\wix-tool\wix.exe'
$WintunDirectory = 'C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-11-wintun\extracted\wintun'
$WireGuardSdkDirectory = 'C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\client-protocols-20261110\wireguard-sdk\extracted\wireguard-nt'
```

Ce sont les arguments effectivement utilisés pour construire le candidat signé 0.7.0-r2 ; aucun nouvel inventaire effectué pour cette remise.

Worktree `BuildRuns/client-protocols-20261110/source`, branche `feat/client-protocols-20261110`. Aucun packaging, publication, installation ni mutation réseau exécutés par ce lot.

## Code actuellement compilé

- Trois templates depuis le profil L3 `PREPRODUCTION_CANDIDATE` avec endpoint Windows ; IDs du contrat Shared et authentification Kerberos. Dispatch avant le lookup L3, identité explicite du pipe transmise.
- Capacités et préautorisation sous impersonation utilisateur, TLS 1.3, refus sans header Kerberos ; stage/confirm/renew/close mTLS sous SYSTEM sans impersonation. Certificat machine du profil, root et révocation fraîche ; aucun export de clé. Confirmation TCP liée à l'IP native vers l'IP pair avec SNI FQDN signé.
- Vérification P-256, identités, RequestDigest, hash du secret, durée de préparation <=120 s, droits privés et DNS explicitement demandés. État de séquences persisté par profil et origine ; délais UTC et monotoniques ; renouvellement toutes les 30 s. Révision/ACL/DNS divergents ferment la connexion.
- Démarrage des vrais moteurs, protection /32 du transport physique, routes RAS sur l'interface de la session, DNS uniquement sur carte éphémère contrôlée par index/GUID/IP. Les DNS signés sont appliqués après confirmation du bail actif, avant Ready, pour ne pas modifier la résolution de l'échange bootstrap mTLS/CRL. Sonde ICMP source + nonce, négociation et bail confirmé requis avant Ready. DNS IPv6 non transposés refusés.
- Nouveau script fixe `Provisionner-Pbk-Managed.ps1`, invoqué par PowerShell inbox avec AllSigned ; PBK individuel sous ProgramFiles/KermariaVpnNativeState/LeaseGuid ; aucune modification des gardes LAB_ONLY. Signature et inclusion du script dans `service` à effectuer par le parent.

## Validation courante

`dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release` : PASS sans avertissement. Test hors Git `../managed-client-tests/ManagedNativeTests.csproj`, source suivable `Agent/ManagedNativeTests.cs` exclue du service : **94 assertions PASS**, sans mutation OS. Syntaxe du script PowerShell : PASS, sans exécution. Régressions ciblées existantes : matrice des 16 choix de protocole PASS et 22 contrôles de droits LAB_ONLY PASS.

Dernier build après intégration de `BrokeredMschapV2` et déplacement du DNS après Confirm : **0 erreur, 0 avertissement**. Le runner privé référence le vrai projet Agent avec le nom d'assembly de test déjà autorisé `Kermaria.Agent.Tests` ; il n'est pas embarqué dans le service. Le normaliseur PBK réutilise le vérificateur de DACL du moteur RAS, notamment l'exception TrustedInstaller limitée aux ancêtres et le traitement des ACE InheritOnly.

## Points d'intégration restants

- `RasAuthentication.BrokeredMschapV2` est intégré par Carson, moteur RAS détenu par son lot ; le client utilise directement cette valeur distincte du laboratoire.
- API parent : stage <=120 s, capacités <=180 s et fermeture d'une préparation non confirmée avec l'enveloppe Stage. Parent a confirmé ces choix.
- Aucune preuve de connexion native gérée contre le nouveau serveur par ce lot à ce stade. Le build et les fixtures ne valent pas preuve Kerberos/mTLS/transport en production.
- Le parent doit inclure et signer `Provisionner-Pbk-Managed.ps1` dans le répertoire `service` du futur MSI 0.7.1. L'invocation impose AllSigned et NonInteractive. Les éventuels libellés du catalogue Shared doivent être actualisés par son propriétaire pour les profils gérés.
- Windows ne fournit pas de génération atomique de route : comparer puis supprimer reste exposé à une suppression/recréation identique par un tiers (ABA). Toute ambiguïté détectée refuse le nettoyage et écrit une quarantaine. Aucun droit « jamais retirer une route existante » n'est revendiqué.

Les autres modifications du worktree appartiennent aux lots parallèles ; aucun commit global effectué.

La sonde utilise `IcmpSendEcho2Ex` avec source explicitement liée et contrôle du nonce ; le layout natif avec pointeurs suit [Interop.ICMP.cs de .NET](https://github.com/dotnet/runtime/blob/main/src/libraries/Common/src/Interop/Windows/IpHlpApi/Interop.ICMP.cs). Les tests synthétiques vérifient la taille minimale et les bornes du pointeur retourné, sans émission réseau.
