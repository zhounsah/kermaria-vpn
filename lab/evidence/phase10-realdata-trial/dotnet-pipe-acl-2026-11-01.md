# Phase 10 : retablissement de la suite .NET en session distante - LAB_ONLY

## Defaut mesure
- Sur RDC-07 en execution distante, la suite complete .NET echouait sur UnauthorizedAccessException a la connexion au pipe de test du service (Program.cs puis ServicePipeAclTests.cs).
- La session a ete controlee : le jeton affiche INTERACTIVE SID=false et NETWORK SID=false. Le service autorise un client INTERACTIVE, son ACL ne doit PAS etre elargie pour le banc.
- Le test du faux serveur non-SYSTEM verifie toujours le refus : IOException ou UnauthorizedAccessException en cas de rejet immediat par l ACL.
- ServicePipeAclTests ouvre desormais le pipe par la fabrique privee CreateServicePipe du vrai code agent via reflection, puis lit la DACL par le handle SERVEUR.
- Assertions conservees : DACL non heritee, SYSTEM FullControl, NETWORK Deny FullControl, INTERACTIVE droits client sans CreateNewInstance.
- Aucun changement de production dans Agent.cs, aucune modification de permissions DACL.

## Validations
- dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release --no-restore : code 0 (premier passage complet).
- Meme commande : code 0 (second passage complet).
- Les tests couvrent la gestion SCM, le refus d un faux serveur, l ACL, les vecteurs KVK1/KVI2, FrameBridge, mTLS/QUIC modelises, renouvellement et revocation, DriverFrameEndpoint.
- Le build .NET avec SDK 10.0.403 a ete effectue dans le worktree experimental ; tests sans pose de service ni pilote.

## Portee et limites
- Sur un poste interactif, l autorisation effective du client doit etre testee separement ; lire la DACL serveur valide la configuration mais ne remplace pas le test de connexion du vrai service sous LocalSystem.
- Le nom et la securite du pipe SERVICE ne sont pas changes ; le controle par reflection est reserve au test.
- DATA_TRIAL de la source pilote 84a45f4 reste non compile ; les 4 builds WDK standard/candidat anterieurs ont code 0 et INF valide.
- Aucun tunnel Windows A/B reel ni trame ARP/ICMP a ete echangee via les miniports.
- Aucun fichier du worktree main ni aucune VM de production n a ete modifie.
