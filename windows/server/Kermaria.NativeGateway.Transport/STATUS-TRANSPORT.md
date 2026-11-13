Reprise Lifecycle/SAM : voir [INTEGRATION-LIFECYCLE.md](INTEGRATION-LIFECYCLE.md). Backend réel compilé, 47 tests synthétiques ; non qualifié nativement. Aucun changement OS.

# Fournisseur transport Windows RRAS

**État : collecte native et chemin d'application implémentés et compilés ; non qualifiés sur serveur Windows.** Les tests synthétiques ne constituent pas une recette RRAS. Aucun appel natif RRAS ni script d'application exécuté. Aucun rôle, service ou VM modifié ; aucun commit. Écritures limitées à ce projet ; Kermaria.Rras, NativeGatewayLab, ControlApi et WFP non modifiés.

## Collecte native réelle en lecture seule

Le constructeur par défaut de MprAdminConnectionCorrelation utilise maintenant NativeRrasConnectionReader, qui appelle le serveur local avec MprAdminServerConnect et MprAdminConnectionEnumEx. Deux captures complètes sont contrôlées, les tampons sont libérés avec MprAdminBufferFree et le serveur déconnecté. Interops et layouts générés par CsWin32 0.3.367 dans ce projet, sans P/Invoke ou structure native manuscrite. Le validateur GUID/identité/projection de Kermaria.Rras reste réutilisé.

Dans la même RAS_CONNECTION_EX : GUID de session, identité rapportée, drapeaux, quarantaine, nom et handle opaque d'interface RRAS. Dans l'union discriminée PPP/IKEv2 : erreur de négociation IPv4, wszAddress, wszRemoteAddress et IPv4SubInterfaceIndex. Réponse partielle, doublons de GUID/handle et texte natif invalide sont refusés.

Le nom d'interface est recherché exactement par ConvertInterfaceAliasToLuid puis GetIfEntry2 : index/LUID/GUID cohérents, alias identique et interface logicielle PPP/tunnel. **La correspondance par nom reste diagnostique : elle ne prouve pas une liaison forte entre le handle RRAS et l'interface IP Helper.** Une résolution absente donne InterfaceAliasNotResolved, sans recherche de remplacement par IP/route. Le sous-index de projection 64 bits reste séparé du NET_IFINDEX et du NET_LUID ; aucune conversion supposée. Le sens des adresses et la résolution d'interface doivent être constatés dans le guest.

ReadSnapshot() expose les champs natifs et les motifs. ReadAndMatch() compare GUID, identité rapportée exacte, IP, interface et protocole. Même DiagnosticMatch laisse KerberosAuthenticated, AdmissionEnabled et InterfaceBindingProven à false. Les deux captures ne sont pas atomiques ; disparition/réutilisation entre lectures reste possible.

**L2TP est refusé :** PPP couvre également PPTP/SSTP et le contrat utilisé n'offre aucun discriminant L2TP/IPsec. Aucun classement par nom de miniport, flags PPP seuls ou IP. Une preuve native supplémentaire non ambiguë du protocole et de sa protection IPsec reste nécessaire.

Un probe exécutable autonome win-x64 en lecture seule est publié et prêt pour le guest parent, dans `Probe/bin/Release/net10.0/win-x64/publish/` (copier tout le répertoire). Il n'a pas été exécuté :

```powershell
dotnet publish windows/server/Kermaria.NativeGateway.Transport/Probe/Transport.NativeProbe.csproj -c Release -r win-x64 --self-contained true
# Dans le guest choisi par le parent uniquement :
Transport.NativeProbe.exe --read-local
```

JSON : statut/erreur, GUID, IP projetées, sous-index, interface résolue et motifs. Aucun nom utilisateur/domaine ou nom d'interface n'est imprimé. Code zéro signifie collecte complète, y compris zéro session ; aucune admission ni connectivité validée.

## Application réelle bornée, non exécutée

RoleConfigurer.ApplyAsync(RrasRoleApplyRequest, IRrasRoleAuthorization, timeout, cancellationToken) exécute uniquement Apply-RrasRole.ps1 intégré à l'assembly. Windows PowerShell x64 système, sans profil ni commande fournie par l'appelant ; données JSON/Base64 non interprétées comme code, modules limités aux chemins système. Cible locale nom/UUID vérifiée dans le script, contrôle administrateur et autorisation parent avant lancement. Délai 1 seconde à 5 minutes avec délai de terminaison/collecte supplémentaire borné ; sortie bornée et signalement explicite d'effets partiels possibles.

- InitializeVpnRole appelle Install-RemoteAccess -VpnType Vpn avec une plage explicite partagée, puis applique la politique. Refus si le rôle VPN existe déjà. Aucun réseau/pool par protocole.
- ConfigureIpsecPolicy exige le rôle installé et zéro connexion active, puis appelle Set-VpnServerConfiguration pour les protocoles et comptages de ports explicites. Politique exposée : AES256/SHA256/Group14/AES256/SHA256128/PFS None. Relecture des valeurs soumises ; absence/différence est un échec.

Ces cmdlets affectent la configuration **globale RRAS**, pas un réseau indépendant par hub. L'autorisation parent doit couvrir cette portée globale, les réservations/conflits du plan partagé et la maintenance exclusive. Le contrôle zéro connexion n'empêche pas une nouvelle connexion concurrente.

Bornes et prérequis manquants :

- Features RemoteAccess et DirectAccess-VPN déjà installées ; installation hors ligne non implémentée faute de contrat source/maintenance. Aucun téléchargement ni modification AD/GPO.
- Aucun remplacement de pool existant, aucune bascule DHCP pour forcer ce remplacement. L'API d'assignation documentée ne sait pas ajouter arbitrairement une plage à un pool statique existant. Application limitée à une seule plage partagée ; validation du plan plus large conservée.
- Aucun certificat/NPS/Kerberos/secret, pare-feu ou admission. Aucune revendication d'activation L2TP sur Server 2025 ou de désactivation des listeners PPTP/SSTP/GRE.
- Pas de redémarrage automatique de RemoteAccess. La documentation IKEv2 prévoit un redémarrage : le parent doit l'intégrer à la maintenance/recette avant de conclure à l'effet de la politique.
- Pas de rollback global automatique. Référence de retour arrière obligatoire, stage d'échec renvoyé. Effets partiels possibles après cmdlet échouée, interruption ou relecture différente ; restauration réelle à prévoir/valider par le parent. Aucune garantie transactionnelle.
- Forme de sortie CIM, chemins des modules et application effective à valider dans le guest ; le script échoue en cas de différence de schéma. Un code zéro atteste seulement l'achèvement des commandes/relectures.

## Validation exécutée

Compilation Release ; 31 contrôles synthétiques PASS : plans sans pools implicites, plages invalides, cible/ports/retour arrière requis, ambiguïtés GUID/IP, changement d'interface, fraîcheur, décodage des structures SDK, sous-index 64 bits non tronqué, texte tronqué/contrôle, flags inconnus et refus PPP vers L2TP. Syntaxe PowerShell validée par le parseur, corps non exécuté. Aucune ABI comparée à un programme C ni recette native Windows revendiquée.

```powershell
dotnet run --project windows/server/Kermaria.NativeGateway.Transport/Tests/Transport.Tests.csproj -c Release
dotnet build windows/server/Kermaria.NativeGateway.Transport/Probe/Transport.NativeProbe.csproj -c Release
```

Références Microsoft : [RAS_CONNECTION_EX](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ras_connection_ex), [EnumEx](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/nf-mprapi-mpradminconnectionenumex), [projection IKEv2](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ikev2_projection_info), [projection PPP](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ppp_projection_info), [alias vers LUID](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-convertinterfacealiastoluid), [installation VPN](https://learn.microsoft.com/en-us/powershell/module/remoteaccess/install-remoteaccess?view=windowsserver2025-ps), [politique IPsec](https://learn.microsoft.com/en-us/powershell/module/remoteaccess/set-vpnserverconfiguration?view=windowsserver2025-ps), [limites assignation IPv4](https://learn.microsoft.com/en-us/powershell/module/remoteaccess/set-vpnipaddressassignment?view=windowsserver2025-ps), [redémarrage IKEv2](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/how-to-configure-diffie-hellman-protocol-over-ikev2-vpn-connections).


## Handoff final One et découverte

ExclusiveProtocolGate et RrasRoleSnapshotHelper sont compilés ; 79 contrôles synthétiques PASS. Reçu privé persistant et lease IAsyncDisposable, rôle owned fourni par autorité Host, global MaxNativeLeases=1 imposé par Host, IKE/L2TP mutuellement exclusifs et WG sans RAS. Aucune exécution native du Gate revendiquée. Détails et contraintes : EXCLUSIVE-PROTOCOL-API.md. Collecteur --discover-l2tp publié self-contained, aucune valeur de marqueur substituée.
