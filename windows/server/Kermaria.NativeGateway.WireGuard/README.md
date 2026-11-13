# Fournisseur serveur WireGuard à un pair

`WireGuardSinglePeerBackend` réutilise `WindowsWireGuardListeningEngine` et les contrats `Kermaria.NetworkAccess`. `StageAsync` reçoit une allocation explicite du plan de hub, génère les paires serveur et cliente via `CreateKeyPairAsync` (pilote WireGuardNT officiel, cartes DOWN sans adresse ni pair), démarre la carte serveur à l'écoute et remet le secret client au broker local authentifié. Le broker devient propriétaire des octets secrets retournés et doit les effacer après livraison. La paire serveur est éphémère par stage et ses tableaux sont effacés après démarrage. Aucune dépendance `wg.exe` ou NSec en production.

Le constructeur exige une action de validation fournie par l’hôte de confiance. Cette action doit vérifier l’admission déjà authentifiée Kerberos/mTLS, la politique courante et la baseline WFP avant tout effet ; le composant ne fabrique pas cette preuve. `QueryNativeAsync` rapporte négociation, adresse et LUID de la session créée. Son état `native-observed-requires-control-confirmation` reste explicitement insuffisant pour attribuer l’identité utilisateur ou ouvrir un permis WFP. Les préfixes de droits ne deviennent pas des routes serveur : la seule route WireGuard est le /32 du pair assigné. Les DNS non transposés sont refusés.

`RenewAsync` conserve exactement le contexte d’identité et de politique initial, avec expiration UTC limitée à trois minutes et échéance monotone. Un changement de droits ou révision exige arrêt et nouveau stage. `StopAsync` ferme le handle et exécute le rollback du moteur. Un nettoyage ambigu conserve la propriété et refuse un autre stage ; un arrêt explicite peut réessayer. Ce fournisseur initial accepte **un seul pair**, pas un hub multi-client.

`WindowsBorrowedNativeNat` lit le nom et le préfixe attendus dans `MSFT_NetNat`. Il n’écrit ni ne supprime de NAT, ne change pas son propriétaire et ne crée aucun refcount. Le NAT est revérifié avant effets et observations, puis par la surveillance de session toutes les secondes. Absence, changement ou lecture impossible provoquent fermeture de la session ; le délai réel comprend le temps des appels natifs/CIM. L’hôte doit appliquer le même principe à ses autres fournisseurs et retirer ses permis WFP à la perte de la session.

Validation : build Release sans avertissement et 12 contrôles locaux PASS (dérivation indépendante NSec dans les fixtures seulement, sessions/NAT simulés). Aucun chargement de DLL, pilote, réseau, NAT ou effet guest exécuté par ces tests. Le test distinct `lab/windows-native-gateway/keygen-native-proof.json` valide la dérivation native et le nettoyage de sa carte DOWN. La preuve WireGuard Windows/Windows du laboratoire concerne le moteur existant ; elle ne qualifie pas encore ce gestionnaire de cycle de vie, ni son intégration Host/ControlApi, ni le déploiement SRV-25. Le risque ABA du rollback des routes du moteur reste ouvert.

Commandes :

```powershell
dotnet build windows/server/Kermaria.NativeGateway.WireGuard/Kermaria.NativeGateway.WireGuard.csproj -c Release
dotnet run --project windows/server/Kermaria.NativeGateway.WireGuard/Tests/WireGuardBackend.Tests.csproj -c Release
```

Le comparateur de laboratoire et les fixtures utilisent [NSec X25519](https://nsec.rocks/docs/api/nsec.cryptography.keyagreementalgorithm) 26.4.0 pour une dérivation indépendante ; la production appelle uniquement l'API kernel WireGuardNT. Aucune primitive cryptographique réimplémentée.
