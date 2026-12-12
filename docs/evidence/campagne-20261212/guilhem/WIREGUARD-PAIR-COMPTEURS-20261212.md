# WireGuard : observation du pair et des compteurs — 12 décembre 2026

Base de campagne `65610a538dbc7a283a2f7b36c0a36b0e427e74ec`, après la tranche locale d'observation réseau. SDK .NET 10.0.405, tests sur poste Windows sans effet réseau ni chargement de pilote.

## Contrat du fournisseur

`WireGuardSinglePeerBackend.ObservePeerAsync` expose pour le bail détenu l'adresse allouée, le condensat de la clé publique configurée, l'heure de lecture et `NativeObservation` : protocole, état, index, adresse locale, compteurs Tx/Rx et dernier handshake. `WireGuardTransportFacade.ObservePeerAsync` exige un holder de cette façade encore ouvert. L'autorisation est revérifiée après la lecture ; protocole, adresse locale et index incohérents sont refusés. La surveillance et les observations existantes emploient la même vérification.

Le condensat identifie une clé configurée et ne constitue pas l'identité de l'utilisateur. La production relit le pair et ses préfixes dans le pilote ; le compteur observé et un handshake ne démontrent pas à eux seuls la remise de trafic applicatif. La lecture peut rendre un état en attente sans handshake. Le Host et les API communes n'ont pas été modifiés : ils ne publient pas cette nouvelle observation. La validation Host, les droits d'accès à une future exposition et la présentation relèvent de l'intégration du lead.

## Vérification

`dotnet run --project windows/server/Kermaria.NativeGateway.WireGuard/Tests/WireGuardBackend.Tests.csproj -c Release --no-restore` : 18 contrôles PASS, avec fixtures de compteurs, attente sans handshake, mauvais bail, protocole/adresse/index incohérents, holder étranger ou fermé et retrait d'autorisation pendant la lecture. NAT et session simulés ; aucun pilote ou réseau modifié. Les refus par exception sont exercés séparément du compteur de contrôles affiché.

## Recette à transmettre

Sur le banc autorisé, le responsable intègre d'abord l'appel du Host par le chemin contrôlé de son choix. Comparer les relevés de cette observation aux lectures natives du pair sur les deux extrémités, puis déclencher du trafic connu et mesurer les variations dans chaque sens. Vérifier également l'état avant handshake, l'arrêt et la révocation. Archiver les résultats expurgés sans clé privée, secret ni configuration complète. Aucun résultat de banc n'est affirmé par ce lot.
