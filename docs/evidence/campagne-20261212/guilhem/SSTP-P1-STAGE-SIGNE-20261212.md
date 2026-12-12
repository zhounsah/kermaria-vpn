# SSTP P1 — préparation signée du client géré

12 décembre 2026 ; Windows x64, SDK .NET 10.0.405. Suite de la projection
`84c7bc5a`. Périmètre : contrats gérés ciblés SSTP, validation Agent,
refus avant provisionnement RAS et tests existants. Aucun Host, API, RRAS,
fournisseur WireGuard, L3 PasswordNetworkGrant ou infrastructure modifié.

## Tranche livrée

Le stage géré accepte en mode **validation SSTP candidate uniquement** une
section optionnelle signée `sstpEap` : identifiant de méthode non nul, identité
attendue bornée et empreinte de configuration. L'absence de cette section,
une empreinte mal formée ou une identité vide sont refusées. Pour les autres
protocoles la section est absente du JSON émis et refusée si elle est présente.
Le contrat générique `Protocol` continue de refuser `sstp`.

`ManagedNativeSstpTrust.VerifyStage` vérifie séparément les signatures des
enveloppes utilisateur et stage avec la clé P-256 déjà employée par le client
géré. Il applique les durées, vérifie le digest de la requête dans la
préautorisation et compare notamment son identifiant au bail, les identités
client/machine/sujet, le profil, l'organisation, le hub, la révision, la
séquence, l'endpoint, le DNS, les droits privés et le digest du matériel reçu.
Ces contrôles utilisent les mécanismes gérés existants ; aucune nouvelle clé ni
autorité n'est créée. Le certificat machine du canal de contrôle géré reste
distinct d'une éventuelle authentification EAP par certificat client.

Le branchement SSTP du parcours existant prévoit, après vérification, le même
checkpoint anti-rejeu et une demande de fermeture du stage signé sur le courtier
avant de refuser l'activation. Une erreur de checkpoint déclenche aussi une
tentative de fermeture. Les tests de cette orchestration utilisent un double ;
aucun courtier réel n'a reçu de stage ni de fermeture. Un stage qui ne passe
pas la vérification ne fournit aucun identifiant de fermeture fiable dans ce
chemin : l'expiration et la réconciliation serveur restent nécessaires. Le
matériel reçu est effacé par le `catch` existant après le refus.

Les modèles gérés ne créent toujours que les trois protocoles existants, les
capacités rejettent SSTP et `ProtocolAvailability` le laisse indisponible. Le
chemin de stage SSTP est donc inatteignable avec les composants actuels et
refuse de toute façon avant route, PBK, dial, confirmation ou publication.
`ManagedNativeRas` refuse aussi explicitement tout protocole autre qu'IKEv2 et
L2TP au lieu de l'interpréter comme L2TP.

## Validation et limites

- `dotnet run --project windows/client/Kermaria.ManagedNative.Tests/Kermaria.ManagedNative.Tests.csproj` : 136 assertions, code 0, dont signatures, contenu modifié, nonce/bail, sujet, machine, client, séquence, révision, configuration EAP absente/invalide, droits, durée, disponibilité, fermeture sur double et refus RAS. Aucun effet OS revendiqué.
- `dotnet run --project shared/Kermaria.NetworkAccess.Tests/Kermaria.NetworkAccess.Tests.csproj` : droits signés et codecs sur fixtures, code 0.
- `dotnet run --project windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -- --dial-fixtures` : 47 tests, code 0.

Une attente EAP signée ne prouve pas l'identité réellement authentifiée ni la
configuration effectivement consommée. Le format exact et la provenance des
octets couverts par l'empreinte devront être définis entre émetteur et lecteur
avant utilisation ; aucune acquisition EAP, preuve anti-ABA, exclusivité RAS,
preuve SSTP native ou admission réseau n'est introduite par cette tranche.
Le renouvellement, le bail confirmé et la révocation SSTP ne sont pas raccordés.

## Minimum à coordonner avec le lead pour Host/API

1. Dans `server/control-api/Kermaria.ControlApi/ManagedNativeApi.cs` et
   l'autorité existante, contrôler le droit SSTP L3 de l'utilisateur et la
   préautorisation Kerberos, transmettre la requête au courtier et signer les
   attentes SSTP issues d'un fournisseur vérifié. Conserver nonce, révision,
   séquence, mTLS machine, audit, refus et expiration. Ne pas modifier le test
   général `ManagedNativeContract.Protocol` avant que les chemins ci-dessous
   soient prêts : il est partagé par les gardes actuelles.
2. Dans `windows/server/Kermaria.NativeGateway.Host/HostConfiguration.cs`,
   `HostCoordinator.cs`, `WindowsHostTransport.cs` et les contrats de courtier
   associés, raccorder explicitement un fournisseur SSTP, son stage et son
   cycle `open/confirm/renew/close`, avec preuve du protocole et du principal de
   la même session, admission par défaut refusée et récupération après panne.
   La projection PPP et un nom de port ne suffisent pas à prouver SSTP.
3. Côté client, fournir l'autorité de dial, la provenance PBK/EAP, l'identité
   EAP réellement consommée, l'exclusivité ou une gestion de référence sûre,
   et l'observation liée du handle, du transport et de l'interface. Ensuite
   seulement raccorder confirmation, renouvellement, révocation, routes/DNS et
   disponibilité. La recette native et la coexistence relèvent de Maxwell.

Le mandat et l'arbitrage du fournisseur doivent préciser le format de la
configuration EAP, la source authentifiée du principal, le coût de migration et
la preuve de transport. Les attentes signées ci-dessus ne tranchent pas ces
choix et ne constituent pas une autorisation d'activation.
