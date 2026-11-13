# Rôle owned, mode One

API compilée dans `Kermaria.NativeGateway.Transport` :

```csharp
var options = new ExclusiveProtocolGateOptions(
    rrasPlan, ownershipId, 1, observedIkeDeviceName, observedL2tpDeviceName)
{ PrivateStateRoot = config.StateRoot };
var gate = new ExclusiveProtocolGate(options, ownedRoleAuthority);
ExclusiveProtocolLease slot = await gate.AcquireAsync(protocol, token);
// slot.Receipt ; puis Open/Observe/Confirm/Close transport.
await slot.DisposeAsync(); // seulement APRÈS fermeture transport/MPR
```

L'autorité `IExclusiveProtocolAuthority.CheckOwnedRole(options)` est fournie par Host : elle doit attester le rôle exclusivement détenu par cette installation, le plan de retour arrière et la baseline WFP. Le composant ne déduit jamais la propriété du simple état Running de RRAS. `MaxNativeLeases` doit valoir exactement 1 ; Host conserve le verrou global WG/RRAS/registration avant cet appel. Cette API ne fournit aucun mode fleet.

Protocoles exacts : `ikev2` → compteurs (1,0), `l2tp_ipsec` → (0,1), `wireguard` → (0,0). Chaque bascule exige inventaire MPR disponible et aucune connexion. Le script fixe interne ne reçoit aucune commande arbitraire ; il configure les ports et ferme les autres listeners, sans toucher NAT ni ancien service Kermaria. Il compare les politiques crypto avant/après. Les compteurs sont ensuite vérifiés dans MPR, pas seulement dans le résultat d'une cmdlet. Si Windows diffère l'application des ports jusqu'à une maintenance, l'appel refuse le stage ; il ne redémarre pas automatiquement RRAS ni ne prétend que la bascule est effective.

Le reçu `exclusive-protocol-owner.json` est écrit avant les effets dans le `PrivateStateRoot` exact, local, préexistant, sans reparse et privé SYSTEM/Administrateurs. Les ancêtres sont contrôlés contre modification/suppression étrangères. Une mutation incomplète conserve le reçu et met en quarantaine. Un redémarrage Host ne réadopte pas silencieusement ce rôle : `GetStatus().Quarantined` signale le reçu orphelin. `ReleaseExactAsync(receipt, token)` exige le reçu persistant conforme, aucune connexion MPR et les mêmes ports/crypto avant fermeture des deux RAS ; il retire ensuite le reçu. Un reçu provisoire incomplet exige intervention explicite du parent, pas suppression aveugle.

La configuration et la suppression de reçu ne sont pas transactionnelles avec les API Windows ; un échec peut laisser des effets partiels. Aucun succès natif du Gate n'est revendiqué : build sans avertissement et contrôles synthétiques seulement.

Découverte bornée des marqueurs de port, sous SYSTEM sur le serveur local et sans connexion :

```powershell
Transport.NativeProbe.exe --discover-l2tp C:\chemin\prive\runtime-config.json
```

La commande lit `MprAdminPortEnum`, exige un seul port observé de type vpn/média L2TP et émet une ligne JSON contenant uniquement `DeviceType`, `MediaName`, `DeviceName`. Aucune valeur LAB ou traduction n'est inventée. Le parent publie ensuite ce JSON dans `HostL2tpPortPolicyFile` sous ACL privées. En API : `RrasRoleSnapshotHelper.DiscoverL2tpPortPolicy(rrasPlan)` ; pour inspection diagnostique ciblée : `Read(rrasPlan)` et `SelectExactPolicy(snapshot, approvedDeviceName)`.
