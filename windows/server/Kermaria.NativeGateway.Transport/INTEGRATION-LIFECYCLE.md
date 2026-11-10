# Intégration RRAS Lifecycle — contrat parent ManagedNative

**Code compilé et 47 assertions synthétiques PASS ; aucune création SAM, fermeture RRAS ou lecture/mutation NAT réelle exécutée pour cette sous-tâche.** Les résultats IKE/WFP du parent ne qualifient pas automatiquement ce nouveau cycle de vie. Aucun commit. Scope uniquement Kermaria.NativeGateway.Transport.

## Références et signatures

Le projet référence `shared/Kermaria.NetworkAccess/Kermaria.NetworkAccess.csproj` et utilise directement `NativeBackendContext`, `NativeBackendRequest`, `NativeBackendStage`, `NativeBackendReply` du contrat parent ; aucun DTO backend dupliqué.

```csharp
public RrasLifecycle(RrasTransportPlan plan, IRrasLifecycleAuthority authority);
public Task<NativeBackendReply> HandleAsync(NativeBackendRequest request, CancellationToken cancellationToken);
public NativeBackendReply CallbackAuth(RrasCryptoAssociation association);
public IReadOnlyList<AuthenticatedRrasConnection> QueryAuthenticatedConnections();
public NativeBackendReply Stop(NativeBackendRequest request);
public NativeBackendReply Renew(NativeBackendRequest request);
public NativeBackendReply Renew(NativeBackendRequest request, RrasCryptoAssociation refreshedAssociation);
public ValueTask DisposeAsync();
public string? MonitorFailure { get; }
```

`HandleAsync` accepte les opérations exactes minuscules `stage`, `confirm`, `stop`, `renew`. RequestId non vide et non réutilisé ; LeaseId non vide. Stop/Renew publics fixent l'opération correspondante. Pas de backend WireGuard dans ce projet : le parent le fournit séparément.

Fichiers : `RrasLifecycle.cs`, `RrasLifecycleContracts.cs`, `WindowsRrasLifecyclePlatform.cs`, `WindowsLocalSamAccounts.cs`. Les hooks parent obligatoires sont :

```csharp
public interface IRrasLifecycleAuthority
{
    void CheckOperation(NativeBackendRequest request, RrasTransportPlan plan);
    void VerifyCryptoAssociation(NativeBackendContext context,
        RrasConnectionEvidence connection, RrasCryptoAssociation association);
    void RevokeAdmission(NativeBackendContext context, string reason);
}
```

Aucun hook permissif fourni par défaut. Le parent vérifie l'autorisation SYSTEM/broker, l'identité mTLS/Kerberos et une liaison cryptographique à **ce GUID RRAS / ce protocole**. Une correspondance d'IP, de nom SAM ou une projection PPP ne constitue pas cette preuve. `RevokeAdmission` permet au parent de fermer sa fenêtre d'admission avant la fermeture transport ; aucune dépendance/code WFP ici.

## Plan fourni par le parent, pas d'adresses actives par défaut

```csharp
public sealed record RrasTransportPlan(
    string ServerMachineName, Guid ServerSmbiosId, string HubId,
    string ClientPool, string GatewayIp,
    ushort Ikev2EndpointPort, ushort L2tpEndpointPort,
    string ServerCertificateThumbprint,
    string BorrowedNatName, string BorrowedNatPrefix);
```

Le parent injecte son pool RAS/gateway/NAT existant dans ce DTO. Aucun nom/adresse SRV25 n'est embarqué dans la bibliothèque. Le pool et la gateway doivent être inclus dans le NAT emprunté. Le pool WG du parent reste indépendant du backend RRAS mais issu du même plan global de hub. DNS non transposé explicitement refusé, préfixes de droits privés canoniques sans chevauchement du pool RRAS. Aucun DHCP/pool/route/interface/rôle n'est modifié par Lifecycle.

## Séquence et secrets

1. `HandleAsync(stage, Context=contexte vérifié)` vérifie machine SYSTEM x64 + nom/SMBIOS et NAT ; crée un compte SAM local seulement pour L2TP, puis retourne NativeBackendStage. Username/Domain = compte technique/nom serveur. SecretMaterial = mot de passe **UTF-8 brut**, non JSON ni Base64, à transmettre via le canal protégé parent et à effacer par l'appelant après usage. IKE renvoie un secret vide : fourniture du certificat client et association cryptographique relèvent du parent. AssignedClientIp reste null : allocation réelle RRAS, aucune IP inventée.
2. Le parent obtient et vérifie la preuve crypto et fournit `RrasCryptoAssociation(LeaseId, RrasSessionId, Protocol, SubjectSid, ClientCertificateSha256, EvidenceId, ExpiresAt)` à CallbackAuth. Le backend recontrôle la session native, les coordonnées du pool/gateway et, pour L2TP, le nom/domaine technique exact. Il n'étiquette pas PPP comme L2TP seul : la preuve spécifique L2TP/IPsec doit être vérifiée par le parent.
3. `HandleAsync(confirm, ClientIp=adresse native, LocalIp=gateway)` exige l'association et un LUID résolu non nul. Il retourne les IP/LUID observés. Aucun permis réseau n'est créé ici.
4. Pour prolonger, utiliser `Renew(request avec Context renouvelé, refreshedAssociation)` : nouveau EvidenceId, même GUID/session/identité/droits, preuve fraîche couvrant la nouvelle échéance et vérification parent ; renouvellement de l'expiration SAM. Le chemin sans preuve fraîche refuse toute prolongation qui dépasserait l'ancienne preuve. Les droits ne sont jamais modifiés par un renouvellement : changement implique nouveau bail.
5. Stop révoque l'admission parent, désactive le compte détenu, ferme uniquement les ports des GUID détenus/revérifiés, vérifie leur disparition puis supprime le compte détenu. Pas de fermeture globale ni de nettoyage d'utilisateurs/session historiques.

`QueryAuthenticatedConnections` ne publie que les sessions associées à une preuve parent encore valide ; cela n'est pas une affirmation d'admission WFP. Pas d'association automatique par IP. Contextes et droits sont copiés ; limites 128 baux actifs et 8192 RequestId par instance (refus au-delà, pas d'éviction permissive).

## SAM / NAT / maintenance

SAM : NetUserAdd niveau 4 local uniquement, compte ordinaire créé désactivé, nom aléatoire 20 caractères, mot de passe aléatoire standard RNG de 48 caractères. Expiration du compte bornée par le bail. Refus NetServerGetInfo des contrôleurs de domaine pour éviter toute création AD. Lecture SID + marqueur du bail, ajout de refus de logon interactif/RDP/batch/service via LSA puis activation. Pas de groupe administrateur, pas de secret en chaîne managée/log/argument de processus. Copies RNG/caractères effacées. Aucune modification NPS ou attribut dial-in AD : le parent doit qualifier l'autorisation NPS des utilisateurs SAM techniques.

NAT : lecture CIM locale `MSFT_NetNat` seulement, nom/préfixe/Active exacts. Aucun New/Set/Remove, refcount ou propriété du NAT. La disparition, changement ou erreur de lecture entraîne la révocation et fermeture des seuls baux détenus. Watcher à une seconde démarré au premier stage ; contrôles supplémentaires à chaque association/confirmation/renouvellement/query. La lecture WMI et les appels MprAdmin synchrones ne sont pas interruptibles atomiquement : une seconde est la cadence, pas une garantie de fermeture instantanée.

Limites réelles à qualifier avant déploiement :

- NPS/local SAM L2TP, dialecte des coordonnées RRAS, présence du champ NAT Active et résolution de LUID à tester dans le guest. Le diagnostic 628/adressage du parent n'est pas contourné ici.
- Aucune preuve native IKE/SAM/NAT/Stop/Renew de ce nouveau fournisseur n'a été obtenue. Tests exécutés uniquement avec doubles et structures SDK fabriquées.
- État des baux en mémoire ; pas encore de récupération persistante après crash SCM. Expiration SAM bloque les nouvelles authentifications, mais n'est pas une preuve de coupure d'une connexion déjà ouverte après crash. Un compte dont NetUserAdd réussit mais la relecture SID échoue reste désactivé et n'est pas supprimé aveuglément. Récupération d'orphelins à prévoir/valider dans le parent avant qualification production.
- Relectures SID/commentaire et GUID/handle/ports avant suppression/déconnexion, mais API Windows sans opération conditionnelle atomique. Réutilisation concurrente de handle ou mutation privilégiée entre contrôle et effet n'est pas exclue ; pas de garantie absolue « jamais toucher existant ».
- `CloseUnconfirmed`/MonitorFailure conserve un bail en fermeture pour nouvelle tentative ; aucune réussite fictive. Le parent doit observer ces états et traiter l'échec de révocation ou de nettoyage.

Commande exécutée : `dotnet run --project windows/server/Kermaria.NativeGateway.Transport/Tests/Transport.Tests.csproj -c Release` → 47 assertions synthétiques PASS. Compilation Release zéro erreur/avertissement ; aucune exécution native/OS, aucune campagne étendue.

## Point final — coordination backend WireGuard distinct

Le parent fournit WireGuard dans `windows/server/Kermaria.NativeGateway.WireGuard/` ; Transport n'y écrit pas et ne référence pas NSec/libsodium. Transport reste RRAS/SAM uniquement.

Dernière revue : protection du cache RequestId après autorisation, vérification de l'expiration après création SAM, preuve renouvelée bornée/UTC, et conservation des ressources détenues dont le nettoyage de stage échoue pour permettre les nouvelles tentatives du watcher.

Dernier état vérifié : build Release du fournisseur et des tests, zéro erreur/avertissement. Les 47 contrôles synthétiques ont été exécutés avant ces derniers ajustements ; ils n'ont pas été relancés pendant cette clôture « code/build uniquement ». Aucun nouveau test guest, redémarrage ou appel natif/OS.

## API façade figée — Open / observation brute / Close

```csharp
public interface IIkeMachinePrincipalResolver
{
    ExpectedIkeMachinePrincipal? ResolveExpectedIkeMachinePrincipal(NativeBackendContext context);
}
public sealed record ExpectedIkeMachinePrincipal(string Domain, string UserName, string EvidenceId, DateTimeOffset ExpiresAt);

public static RrasTransportFacade RrasTransportFacade.CreateWindows(
    RrasTransportPlan plan, IRrasLifecycleAuthority authority, IIkeMachinePrincipalResolver resolver);
public Task<RrasOpenResult> RrasTransportFacade.OpenAsync(NativeBackendContext context, CancellationToken cancellationToken);
public Task<RrasObservedBinding?> RrasTransportFacade.ObserveAsync(RrasTransportHolder holder, string nativeClientIp, CancellationToken cancellationToken);
public Task RrasTransportFacade.CloseAsync(RrasTransportHolder holder, CancellationToken cancellationToken);
public Task<NativeBackendReply> RrasTransportFacade.RenewAsync(RrasTransportHolder holder, NativeBackendContext context,
    RrasCryptoAssociation refreshedAssociation, CancellationToken cancellationToken);
```

`RrasOpenResult` contient `Holder` opaque et `StageMaterial` (`NativeBackendStage` partagé). `RrasObservedBinding` contient ClientIp, PeerIp, InterfaceLuid, InterfaceGuid, RrasSessionId, Protocol, ActualCryptoIdentity, CreatedAfterStage, ObservedAt. La façade lit réellement MPR avant CallbackAuth ; elle enregistre la connexion détenue pour Close sans fabriquer une identité utilisateur. Le parent conserve ses callbacks Lifecycle pour l'admission mTLS/Kerberos. Sérialiser les opérations par holder dans le bridge hôte.

IKE : resolver obligatoire avant Stage ; null/ambiguïté ou preuve expirée refusée. Aucune déduction depuis ClientId, SID utilisateur, GUID matériel ou IP. Comparaison au principal Domain/UserName réellement rapporté par MPR ; auth native CERT et encryption non nulle obligatoires. ActualCryptoIdentity est `MprIkev2CertificateReportedMachinePrincipal` avec valeurs natives, pas une empreinte de certificat client : MPR ne fournit pas cette empreinte. Le lookup est relu à l'observation et doit rester identique à celui du stage ; renouvellement explicite pour changer l'échéance de sa preuve.

CreatedAfterStage : GUID absent du baseline avant stage ET borne conservatrice obtenue depuis ObservedAt - dwConnectDuration - 1 seconde >= début stage. La précision entière de la durée peut entraîner un refus conservateur, jamais une datation inventée. Deux captures natives ignorent seulement l'évolution normale de la durée pour leur comparaison de stabilité.

L2TP : username SAM aléatoire unique de 20 caractères ; ajout réel au groupe local partagé `KermariaNativeTransport` (créé si absent, jamais supprimé), pas de groupe AD. Domain retourné = ServerMachineName NetBIOS de 15 caractères maximum. ActualCryptoIdentity rapporte le principal SAM et l'auth PPP natifs. **Protocol reste `ppp_unclassified` avant preuve IPsec parent : la projection MPR seule ne distingue pas L2TP de SSTP/PPTP. Ne pas convertir ce résultat en L2TP dans le bridge par simple correspondance IP.**

Close réessaie Stop pendant dix secondes (horloge monotone) ; Stop ne supprime le compte qu'après disparition des enregistrements MPR détenus. IKE non encore associé peut être retrouvé par baseline + durée + principal autoritatif + mode CERT ; ambiguïté donne CloseUnconfirmed plutôt qu'une fermeture globale. La durée ne borne pas un appel MPR synchrone bloqué. Le groupe local NPS et NAT emprunté sont conservés.

Dernière validation : compilation Release fournisseur + tests zéro erreur/avertissement. Façade et groupe SAM compilés uniquement ; pas de nouveaux tests invités, de reboot ou de qualification native de ces changements. Les 47 assertions antérieures ne couvrent pas encore cette nouvelle façade.

## Façade Host : Confirm court et observation pending sans IP déclarée

APIs ajoutées et compilées :

```csharp
public Task<RrasObservedBinding?> ObservePendingAsync(RrasTransportHolder holder, CancellationToken cancellationToken);
public Task<NativeBackendReply> ConfirmAsync(RrasTransportHolder holder, NativeBackendContext activeCtx,
    RrasCryptoAssociation trustedFresh, CancellationToken cancellationToken);
```

ConfirmAsync effectue une observation native fraîche, puis Lifecycle.ConfirmActive appelle CallbackAuth et Confirm avec adoption du contexte actif. L'échéance active peut être **plus courte** que le stage (stage now+115 s vers actif now+60 s). Identité/droits inchangés requis ; Renew conserve ensuite sa sémantique d'extension avec preuve fraîche. Pas de Renew pour la transition Stage -> Active.

ObservePendingAsync énumère les lignes MPR ; sélection par nouveau GUID/durée post-stage, principal machine autoritatif ou compte SAM unique, et source physique MPR égale à TransportClientIp du contexte parent. L'IP du tunnel vient de MPR et n'est jamais une IP revendiquée par le client.

La nouvelle preuve L2TP réelle en lecture seule est dans WindowsL2tpIpsecEvidence.cs : BFE engine local, IPsecSaContextEnum1, IkeextSaEnum1, libération des pages et handles sans ajout/modification de filtres/politiques. La corrélation exige :

- Port MPR unique énuméré avec hConnection parent exact et hPort valide, condition AUTHENTICATED, triplet DeviceType/MediaName/DeviceName égal exactement à la politique approuvée du Host.
- Session MPR PPP liée au compte SAM unique, IP/gateway natives, source et destination physiques natives présentes.
- Une seule paire IPsec entrante/sortante cohérente, IPv4 transport, UDP et ports local/distant 1701 (valeurs traffic ou conditions égalité du filtre transport), ESP auth+cipher AES128/192/256.
- mmSaId entrant/sortant identique, liaison à une SA IKEEXT **IKEv1**, endpoints physiques identiques à MPR, authentification par certificat des deux pairs. Hashes SHA256 calculés sur le DER public retourné par IKEEXT ; aucune clé privée/clé de SA n'est copiée ou journalisée.
- ID de contexte SA absent du baseline capturé avant Stage. Il s'agit d'une nouvelle SA observée : l'API ne donne pas ici de timestamp de création SA. La preuve temporelle CreatedAfterStage du binding reste celle de MPR, avec borne conservatrice.

Seulement après cette chaîne, Protocol vaut l2tp_ipsec et ActualCryptoIdentity.IpsecEvidence est renseigné. Aucune classification L2TP sur PPP, nom de port ou IP seuls. Absence/ambiguïté/droits insuffisants/algorithme ou schéma inconnu refusés ; Confirm ne fournit aucun succès sans preuve. CallbackAuth, Renew et le watcher recontrôlent cette preuve ; perte SA entraîne le chemin de révocation/fermeture des baux détenus.

**Configuration Host nécessaire, sans valeur inventée :**

```csharp
var portPolicy = new RrasL2tpNativePortPolicy(deviceType, mediaName, deviceName);
var facade = RrasTransportFacade.CreateWindows(plan, authority, ikeResolver, portPolicy);
```

Les trois chaînes doivent provenir d'un inventaire natif de confiance du miniport L2TP et être approuvées côté serveur, jamais d'une requête cliente. Le CreateWindows à trois paramètres reste compatible mais n'autorise pas L2TP sans cette politique : pas de nom anglais/localisé supposé par défaut. La façade n'installe aucun filtre WFP et ne change pas NPS.

Dernière vérification : build Release Transport + tests **zéro erreur/avertissement** ; pas d'exécution native, de nouveau test guest ou reboot. Les 47 tests antérieurs ne couvrent pas encore cette chaîne SA/ports/Confirm. Vérification du comportement effectif de ces API sur guest reste absente et ne doit pas être déclarée PASS.

Références Microsoft : [IPSEC_TRAFFIC1](https://learn.microsoft.com/en-us/windows/win32/api/ipsectypes/ns-ipsectypes-ipsec_traffic1), [IPSEC_SA_CONTEXT1](https://learn.microsoft.com/en-us/windows/win32/api/ipsectypes/ns-ipsectypes-ipsec_sa_context1), [IKEEXT_SA_DETAILS1](https://learn.microsoft.com/en-us/windows/win32/api/iketypes/ns-iketypes-ikeext_sa_details1), [RAS_PORT_0](https://learn.microsoft.com/en-us/windows/win32/api/mprapi/ns-mprapi-ras_port_0).
