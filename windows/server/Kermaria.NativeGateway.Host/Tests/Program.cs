using System.IO.Pipes;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.NativeGateway.Host;
using Kermaria.NativeGateway.Policy;
using Kermaria.NetworkAccess;

if (args.FirstOrDefault() is "--openvpn-provisioning" or "--openvpn-provisioning-fixtures" or "--openvpn-incomplete-fixtures")
{
    Environment.ExitCode = OpenVpnProvisioningPreflight.Run(args);
    return;
}

OpenVpnPeerEvidenceTests.Run();
await OpenVpnHostBootstrapTests.RunAsync();
await OpenVpnWorkerChannelTests.RunAsync();

if (args is ["--prove-wintun-owned-route", var driver])
{
    await WintunOwnedRouteProof.RunAsync(driver);
    return;
}
if (args is ["--prove-ipsec-private-listener", var fixtureDriver, var candidateHash])
{
    await WintunOwnedRouteProof.RunAsync(fixtureDriver, candidateHash);
    return;
}

int checks=0;
void Check(bool ok,string name){if(!ok)throw new Exception(name);checks++;Console.WriteLine("PASS "+name);}
void Reject(Action action,string name){try{action();}catch(Exception e)when(e is ArgumentException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or JsonException or OverflowException){Check(true,name);return;}throw new Exception("Refus attendu: "+name);}
async Task RejectAsync(Func<Task> action,string name){try{await action();}catch(Exception e)when(e is ArgumentException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or JsonException or EndOfStreamException){Check(true,name);return;}throw new Exception("Refus attendu: "+name);}
NativeBackendReply Reply(byte[] bytes)=>TestReply.Read(bytes);
var cleanupProvider = Guid.NewGuid();
var cleanupSublayer = Guid.NewGuid();
var cleanupFilter = Guid.NewGuid();
string cleanupHash = new('A', 64);
var cleanupIntent = new HostWfpIntent("kermaria-native-host-wfp-intent-v1", cleanupHash, cleanupProvider, cleanupSublayer);
var cleanupReceipt = new HostWfpReceipt("kermaria-native-host-wfp-receipt-v1", cleanupHash,
    new WfpBaselineReceipt(cleanupProvider, cleanupSublayer, cleanupHash, cleanupHash,
        [new WfpFilterReceipt(cleanupFilter, 1, cleanupHash, cleanupHash)]));
NativeGatewayMsiCleanup.Validate(cleanupIntent, cleanupReceipt);
Check(true, "nettoyage MSI accepte une intention et un reçu WFP cohérents");
Reject(() => NativeGatewayMsiCleanup.Validate(cleanupIntent, cleanupReceipt with { ConfigDigest = new string('B', 64) }), "nettoyage MSI refuse un digest différent");
Reject(() => NativeGatewayMsiCleanup.Validate(cleanupIntent, cleanupReceipt with { Receipt = cleanupReceipt.Receipt with { Provider = Guid.NewGuid() } }), "nettoyage MSI refuse un fournisseur différent");
Reject(() => NativeGatewayMsiCleanup.Validate(cleanupIntent, cleanupReceipt with { Receipt = cleanupReceipt.Receipt with { Filters = [cleanupReceipt.Receipt.Filters[0], cleanupReceipt.Receipt.Filters[0]] } }), "nettoyage MSI refuse les filtres dupliqués");
Reject(() => NativeGatewayMsiCleanup.Validate(cleanupIntent, cleanupReceipt with { Receipt = cleanupReceipt.Receipt with { Filters = [cleanupReceipt.Receipt.Filters[0] with { SecurityFingerprint = "" }] } }), "nettoyage MSI refuse une empreinte de sécurité absente");
Check(NativeGatewayMsiCleanup.AllAbsent(new WfpPolicyStatus(false, false, [new WfpObjectStatus(cleanupFilter, false, false)])), "nettoyage MSI accepte les objets enregistrés tous absents");
Check(!NativeGatewayMsiCleanup.AllAbsent(new WfpPolicyStatus(false, false, [new WfpObjectStatus(cleanupFilter, true, false)])), "nettoyage MSI refuse une absence partielle");
checks += HostPeerRouteTests.Run();
checks += L2tpResourceClaimTests.Run();
var cfg=Fixture.Config();HostConfiguration.Validate(cfg);Check(true,"configuration des sous-blocs et réservations");
var communityConfig = cfg with { EnabledProtocols = ["openvpn"], OpenVpnRegistrationSha256 = new('D',64) };
if (ManagedNativeContract.OpenVpnCandidateBuild)
{
    HostConfiguration.Validate(communityConfig);
    Check(HostConfiguration.OpenVpnOnly(communityConfig) && !HostConfiguration.UsesRras(communityConfig),
        "Community reste dédié et ne sélectionne aucun rôle RRAS");
    Check(!HostConfiguration.AllowsProtocol(cfg, "openvpn"),
        "aucune disponibilité Community sans inscription explicite");
}
else Reject(() => HostConfiguration.Validate(communityConfig), "Community n'est pas activable dans le paquet standard");
Reject(() => HostConfiguration.Validate(communityConfig with { OpenVpnRegistrationSha256 = null }),
    "Community sans inscription protégée refusé");
Reject(() => HostConfiguration.Validate(communityConfig with { EnabledProtocols = ["openvpn", "wireguard"] }),
    "Community incompatible avec le rôle natif mixte");

var gatePlan = new Kermaria.NativeGateway.Transport.RrasTransportPlan(Environment.MachineName, cfg.ServerMachineId,
    cfg.Hub, cfg.RasPoolPrefix, cfg.RasGatewayIp, 500, 1701, cfg.ServerCertificateThumbprint, cfg.BorrowedNatName, cfg.BorrowedNatPrefix);
var gateRole = new HostRoleOwnershipFile("kermaria-native-host-role-owner-v1", cfg.Mode, cfg.ServerMachineId,
    cfg.Organization, cfg.Hub, "fixture-owner", 1, "fixture-ike", "fixture-l2tp");
var gateOptions = WindowsHostTransport.CreateGateOptions(cfg, gatePlan, gateRole);
Check(gateOptions.PrivateStateRoot == cfg.StateRoot && gateOptions.OwnershipId == gateRole.OwnershipId &&
    gateOptions.MaxNativeLeases == 1, "reçu du rôle exclusif lié au répertoire privé de la passerelle");
var wireGuardOnly = cfg with { EnabledProtocols = ["wireguard"] };
HostConfiguration.Validate(wireGuardOnly);
var minimalWireGuard = wireGuardOnly with { RasPoolPrefix = "", RasGatewayIp = "", RasFirstClientIp = "", RasLastClientIp = "" };
HostConfiguration.Validate(minimalWireGuard);
Check(HostConfiguration.Plan(minimalWireGuard).Pools.SequenceEqual([Ipv4Prefix.Parse(cfg.WireGuardPoolPrefix)]) &&
    HostConfiguration.Plan(minimalWireGuard).Baseline.Count == 3, "la baseline WireGuard seule ne nécessite aucun pool RAS");
Check(HostConfiguration.Plan(wireGuardOnly).Pools.Count == 2, "le pool RAS explicite d'une configuration existante reste couvert");
Reject(() => HostConfiguration.Validate(minimalWireGuard with { RasGatewayIp = cfg.RasGatewayIp }),
    "un bloc RAS incomplet reste refusé");
Reject(() => HostConfiguration.Validate(minimalWireGuard with { EnabledProtocols = ["ikev2", "wireguard"] }),
    "un fournisseur RAS activé exige son bloc d'adresses");
await using (var dedicated = new WindowsHostTransport(minimalWireGuard, _ => { }, _ => { }, () => { }))
{
    var dial = Fixture.Context(new FixtureClock(), Guid.NewGuid());
    dedicated.ValidateOpenContext(dial);
    Check(true, "WireGuard seul construit le fournisseur sans fichier de rôle RRAS");
    Reject(() => dedicated.ValidateOpenContext(dial with { Protocol = "ikev2" }), "IKEv2 refusé sur le fournisseur WireGuard seul");
    Reject(() => dedicated.ValidateOpenContext(dial with { Protocol = "l2tp_ipsec" }), "PPP refusé sur le fournisseur WireGuard seul");
}
var mixed = cfg with { EnabledProtocols = ["wireguard", "ikev2"] };
Check(!HostConfiguration.UsesRras(wireGuardOnly) && HostConfiguration.UsesRras(mixed) &&
    HostConfiguration.UsesRras(cfg), "seul le provisionnement WireGuard dédié écarte le rôle historique");
int baselineCount = HostConfiguration.Plan(wireGuardOnly).Baseline.Count;
Check(PersistentHostAdmission.AcceptFilterCount(wireGuardOnly, baselineCount, baselineCount) &&
    PersistentHostAdmission.AcceptFilterCount(wireGuardOnly, baselineCount, baselineCount + 2),
    "WireGuard relit la baseline dédiée ou le reçu antérieur complet");
Check(!PersistentHostAdmission.AcceptFilterCount(wireGuardOnly, baselineCount, baselineCount - 1) &&
    !PersistentHostAdmission.AcceptFilterCount(wireGuardOnly, baselineCount, baselineCount + 1) &&
    !PersistentHostAdmission.AcceptFilterCount(wireGuardOnly, baselineCount, baselineCount + 3),
    "WireGuard refuse les reçus de taille partielle ou inattendue");
Check(PersistentHostAdmission.AcceptFilterCount(mixed, baselineCount, baselineCount + 2) &&
    !PersistentHostAdmission.AcceptFilterCount(mixed, baselineCount, baselineCount),
    "le rôle mixte exige toujours les filtres IPv6 PPP");
var ikeOnly = cfg with { EnabledProtocols = ["ikev2"] };
HostConfiguration.Validate(ikeOnly);
var parsedIkeOnly = StrictJson.Read<NativeGatewayRuntimeConfig>(JsonSerializer.SerializeToUtf8Bytes(ikeOnly, ManagedNativeContract.Json));
Check(parsedIkeOnly.EnabledProtocols?.SequenceEqual(["ikev2"]) == true, "sélection IKEv2 lue depuis la configuration privée");
Check(HostConfiguration.StateDigest(ikeOnly) == HostConfiguration.StateDigest(cfg), "sélection sans modification de l'ancre durable");
Check(HostConfiguration.AllowsProtocol(cfg, "wireguard"), "configuration historique toujours compatible");
Check(!HostConfiguration.AllowsProtocol(cfg with { EnabledProtocols = [] }, "ikev2"), "liste vide refuse même IKEv2");
Reject(() => HostConfiguration.Validate(cfg with { EnabledProtocols = ["ikev2", "ikev2"] }), "protocole natif dupliqué refusé");
Reject(() => HostConfiguration.Validate(cfg with { EnabledProtocols = ["sstp"] }), "protocole hors liste refusé");
var windowsIpsec = cfg with { PhysicalAddress = "192.168.55.10", EnabledProtocols = ["l2tp_ipsec"], WindowsIpsecRegistrationSha256 = new string('A',64) };
HostConfiguration.Validate(windowsIpsec);
HostConfiguration.Validate(windowsIpsec with { EnabledProtocols = ["ikev2"] });
Check(true, "fournisseur IKEv2 Windows dédié autorisé par la configuration privée");
var minimalIpsec = windowsIpsec with
{
    WireGuardPoolPrefix = "", WireGuardGatewayIp = "", WireGuardFirstClientIp = "", WireGuardLastClientIp = "",
    WireGuardListenPort = 0, WireGuardLibraryPath = "", WireGuardLibrarySha256 = ""
};
HostConfiguration.Validate(minimalIpsec);
HostConfiguration.Validate(minimalIpsec with { EnabledProtocols = ["ikev2"] });
Check(HostConfiguration.Plan(minimalIpsec).Pools.SequenceEqual([Ipv4Prefix.Parse(cfg.RasPoolPrefix)]) &&
    HostConfiguration.Plan(minimalIpsec).Baseline.Count == 3, "IPsec dédié prépare sa baseline sans WireGuard");
Reject(() => HostConfiguration.Validate(minimalIpsec with { WireGuardListenPort = cfg.WireGuardListenPort }),
    "configuration WireGuard partielle refusée");
Reject(() => HostConfiguration.Validate(minimalIpsec with { EnabledProtocols = null, WindowsIpsecRegistrationSha256 = null }),
    "le format historique exige toujours le fournisseur WireGuard complet");
Reject(() => HostConfiguration.Validate(windowsIpsec with { EnabledProtocols = ["l2tp_ipsec", "ikev2"] }), "partage du fournisseur IPsec dédié refusé");
Reject(() => HostConfiguration.Validate(windowsIpsec with { PhysicalAddress = "203.0.113.1" }), "fournisseur IPsec Windows limité à une adresse privée");
var controllerProof = new WindowsIpsecToolReply("established", 1, 2, 3, 4);
WindowsIpsecLeaseController.ValidateReply("observe", "l2tp_ipsec", controllerProof);
WindowsIpsecLeaseController.ValidateReply("observe", "ikev2", controllerProof);
Reject(() => WindowsIpsecLeaseController.ValidateReply("observe", "l2tp_ipsec", controllerProof with { InboundSpi = null }), "association VICI sans SPI entrant refusée");
Reject(() => WindowsIpsecLeaseController.ValidateReply("observe", "ikev2", controllerProof with { State = "waiting" }), "attente VICI avec identifiants actifs refusée");
var ipsecProfile = new WindowsIpsecProfile("192.168.10.1", "192.168.10.2", "10.0.0.2", "server", "peer", "aa", "bb", "a", "b", ["10.0.0.0/24"]);
var armLease = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
var armRequest = WindowsIpsecLeaseController.CreateRequest("arm", armLease, "ikev2", ipsecProfile, 17, 120_000);
using (var document = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(armRequest, ManagedNativeContract.Json)))
{
    var root = document.RootElement;
    Check(root.EnumerateObject().Count() == 6 && root.GetProperty("operation").GetString() == "arm" &&
        root.GetProperty("protocol").GetString() == "ikev2" && root.GetProperty("leaseId").GetString() == armLease.ToString("N") &&
        root.GetProperty("profile").ValueKind == JsonValueKind.Object && root.GetProperty("generation").GetUInt64() == 17 &&
        root.GetProperty("durationMs").GetUInt32() == 120_000, "requête arm conforme au contrat VICI");
}
var disarmRequest = WindowsIpsecLeaseController.CreateRequest("disarm", null, "ikev2", null, 17);
using (var document = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(disarmRequest, ManagedNativeContract.Json)))
{
    var root = document.RootElement;
    Check(root.EnumerateObject().Count() == 3 && root.GetProperty("operation").GetString() == "disarm" &&
        root.GetProperty("protocol").GetString() == "ikev2" && root.GetProperty("generation").GetUInt64() == 17,
        "requête disarm omet le bail, le profil et la durée");
}
using (var document = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(WindowsIpsecLeaseController.CreateRequest("close", armLease, "ikev2", null), ManagedNativeContract.Json)))
    Check(document.RootElement.EnumerateObject().Count() == 3, "requête close conserve son format historique");
Reject(() => WindowsIpsecLeaseController.CreateRequest("arm", armLease, "ikev2", ipsecProfile, 0, 1), "génération arm nulle refusée");
Reject(() => WindowsIpsecLeaseController.CreateRequest("arm", armLease, "ikev2", ipsecProfile, 1, 0), "durée arm nulle refusée");
Reject(() => WindowsIpsecLeaseController.CreateRequest("arm", armLease, "ikev2", ipsecProfile, 1, 120_001), "durée arm excessive refusée");
Reject(() => WindowsIpsecLeaseController.CreateRequest("arm", Guid.Empty, "ikev2", ipsecProfile, 1, 1), "bail arm vide refusé");
Reject(() => WindowsIpsecLeaseController.CreateRequest("disarm", armLease, "ikev2", null, 1), "bail disarm inattendu refusé");
Reject(() => WindowsIpsecLeaseController.CreateRequest("disarm", null, "ikev2", null, 0), "génération disarm nulle refusée");
WindowsIpsecLeaseController.ParseReply("arm", "ikev2", 17, Encoding.UTF8.GetBytes("{\"state\":\"armed\",\"generation\":17}"));
WindowsIpsecLeaseController.ParseReply("disarm", "ikev2", 17, Encoding.UTF8.GetBytes("{\"state\":\"disarmed\",\"generation\":17}"));
Check(true, "acquittements arm et disarm de la génération exacte acceptés");
Reject(() => WindowsIpsecLeaseController.ParseReply("arm", "ikev2", 17, Encoding.UTF8.GetBytes("{\"state\":\"armed\",\"generation\":18}")), "autre génération refusée");
Reject(() => WindowsIpsecLeaseController.ParseReply("arm", "ikev2", 17, Encoding.UTF8.GetBytes("{\"state\":\"armed\"}")), "génération manquante refusée");
Reject(() => WindowsIpsecLeaseController.ParseReply("arm", "ikev2", 17, Encoding.UTF8.GetBytes("{\"state\":\"armed\",\"generation\":17,\"ikeId\":null}")), "champ optionnel inattendu même nul refusé");
Reject(() => WindowsIpsecLeaseController.ParseReply("disarm", "ikev2", 17, Encoding.UTF8.GetBytes("{\"state\":\"armed\",\"generation\":17}")), "état incorrect refusé");
Reject(() => WindowsIpsecLeaseController.ParseReply("arm", "ikev2", 17, Encoding.UTF8.GetBytes("{\"state\":\"armed\",\"generation\":17,\"generation\":17}")), "génération dupliquée refusée");
var privateEndpoint = System.Net.IPAddress.Parse(windowsIpsec.PhysicalAddress);
WindowsIpsecDaemonScope.UdpBinding[] ikeSockets = [new(privateEndpoint, 500, 27), new(privateEndpoint, 4500, 27)];
Check(WindowsIpsecDaemonScope.HasExclusiveIkeListeners(ikeSockets, 27, privateEndpoint, 500, 4500), "deux écoutes IKE de la passerelle sur l'adresse approuvée");
Check(!WindowsIpsecDaemonScope.HasExclusiveIkeListeners([ikeSockets[0], new(System.Net.IPAddress.IPv6Any, 4500, 27)], 27, privateEndpoint, 500, 4500), "écoute IKE globale refusée");
Check(!WindowsIpsecDaemonScope.HasExclusiveIkeListeners([..ikeSockets, new(privateEndpoint, 6400, 27)], 27, privateEndpoint, 500, 4500), "écoute UDP inattendue du fournisseur refusée");
foreach (var overlapping in new[] { privateEndpoint, privateEndpoint.MapToIPv6(),
    System.Net.IPAddress.Any, System.Net.IPAddress.IPv6Any })
    Check(!WindowsIpsecDaemonScope.HasExclusiveIkeListeners([..ikeSockets, new(overlapping, 4500, 28)],
        27, privateEndpoint, 500, 4500), "écoute IKE concurrente sur adresse commune refusée");
Check(WindowsIpsecDaemonScope.HasExclusiveIkeListeners(
    [..ikeSockets, new(System.Net.IPAddress.Parse("192.0.2.15"), 4500, 28), new(privateEndpoint, 123, 28)],
    27, privateEndpoint, 500, 4500), "écoutes isolées sur autre adresse ou autre port conservées");
Reject(()=>HostConfiguration.Validate(cfg with{RasPoolPrefix="10.244.25.0/25"}),"recouvrement legacy refusé");
Reject(()=>HostConfiguration.Validate(cfg with{ControlPort=0}),"port de contrôle nul refusé");
HostConfiguration.Validate(cfg with { ControlPort = 24443 });
Check(true, "port de contrôle explicitement configurable");
Reject(()=>HostConfiguration.Validate(cfg with{WireGuardFirstClientIp=cfg.WireGuardGatewayIp}),"gateway dans allocation refusée");
Check(HostCommand.Parse(new[]{"--prepare-baseline","--config",@"C:\LAB_ONLY\runtime.json"}).PrepareBaseline,"CLI préparation explicite seule exception hors SCM");
Check(!HostCommand.Parse(new[]{"--config",@"C:\LAB_ONLY\runtime.json"}).PrepareBaseline,"CLI service distincte de la préparation");
Reject(()=>HostCommand.Parse(new[]{"--prepare-baseline","--config",@"C:\LAB_ONLY\runtime.json","--shell","x"}),"CLI aucune commande additionnelle");
Check(WindowsHostTransport.AcceptStoppedMpr(1062,System.ServiceProcess.ServiceControllerStatus.Stopped,0),"MPR1062 accepté seulement avec SCMStopped et zéroPPP");
Check(!WindowsHostTransport.AcceptStoppedMpr(1722,System.ServiceProcess.ServiceControllerStatus.Stopped,0),"MPRautreerreur pas assimilée à absence");
Check(!WindowsHostTransport.AcceptStoppedMpr(1062,System.ServiceProcess.ServiceControllerStatus.Running,0),"MPR1062 refusé si SCMrunning");
Check(!WindowsHostTransport.AcceptStoppedMpr(1062,System.ServiceProcess.ServiceControllerStatus.Stopped,1),"MPR1062 refusé si PPPactif");
var request=new NativeBackendRequest("status",Guid.NewGuid(),Guid.Empty);
byte[]json=JsonSerializer.SerializeToUtf8Bytes(request,ManagedNativeContract.Json);
Check(NativeHostFrames.Parse(json)==request,"DTO Shared strict sans duplication");
Reject(()=>NativeHostFrames.Parse(Encoding.UTF8.GetBytes("{\"operation\":\"status\",\"Operation\":\"open\",\"requestId\":\""+Guid.NewGuid()+"\",\"leaseId\":\""+Guid.Empty+"\"}")),"doublon JSON variant la casse refusé");
Reject(()=>NativeHostFrames.Parse(Encoding.UTF8.GetBytes("{\"operation\":\"status\",\"requestId\":\""+Guid.NewGuid()+"\",\"leaseId\":\""+Guid.Empty+"\",\"arbitraryShell\":\"x\"}")),"champ non contractuel refusé");
Reject(()=>NativeHostFrames.Parse(new byte[131073]),"taille JSON bornée");
using(var stream=new MemoryStream()){await NativeHostFrames.WriteAsync(stream,json,default);Check(BinaryPrimitives.ReadUInt32LittleEndian(stream.ToArray())==(uint)json.Length,"frame longueur UInt32 little-endian");stream.Position=0;Check((await NativeHostFrames.ReadAsync(stream,default)).SequenceEqual(json),"frame aller-retour");}
using(var stream=new MemoryStream(new byte[]{1,0,2,0})){await RejectAsync(()=>NativeHostFrames.ReadAsync(stream,default),"longueur surdimensionnée refusée avant allocation");}
using(var stream=new MemoryStream(new byte[]{10,0,0,0,1})){await RejectAsync(()=>NativeHostFrames.ReadAsync(stream,default),"frame tronquée refusée");}
var acl=LocalHostPipe.Security();
var rules=acl.GetAccessRules(true,true,typeof(System.Security.Principal.SecurityIdentifier)).Cast<PipeAccessRule>().ToArray();
Check(rules.Count(r=>r.AccessControlType==AccessControlType.Allow)==2&&rules.Any(r=>r.IdentityReference.Value=="S-1-5-2"&&r.AccessControlType==AccessControlType.Deny),"pipe ACL privés SYSTEM/Admins et Network refusé");

var store=new MemoryStore();string digest=new('A',64);var ledger=new HostLedger(store,digest);
Check(ledger.Epoch==1&&ledger.Sequence==0,"première identité durable");
Guid req=Guid.NewGuid();Check(ledger.Begin(req,digest) is null,"intention persistée avant effet");
Reject(()=>ledger.Begin(req,digest),"reprise pending ambiguë refusée");
byte[]material=Encoding.UTF8.GetBytes("LAB_ONLY_private_response");ledger.Complete(req,digest,material);
Check(!Encoding.UTF8.GetString(store.Files["host-ledger.json"]).Contains("LAB_ONLY_private_response",StringComparison.Ordinal),"réponse protégée DPAPI dans le journal");
Check(ledger.Begin(req,digest)!.SequenceEqual(material),"réponse idempotente déchiffrée");
Reject(()=>ledger.Begin(req,new string('B',64)),"RequestId autre digest refusé");
long sequence=ledger.Sequence;ledger=new(store,digest);Check(ledger.Epoch==2&&ledger.Sequence==sequence,"epoch avancée et compteur conservé au redémarrage");
Guid lease=Guid.NewGuid();ledger.Lease(lease,"client1","opening");
Reject(()=>ledger.Lease(Guid.NewGuid(),"client1","opening"),"un bail par client");
ledger.Lease(lease,"client1","closed");Reject(()=>ledger.Lease(lease,"client1","opening"),"tombstone non réouvrable");
var missing=store.Clone();missing.Files.Remove("host-ledger.json");Reject(()=>new HostLedger(missing,digest),"journal manquant après ancre interdit le reset");
var changed=store.Clone();changed.Files["host-ledger.json"][10]^=1;Reject(()=>new HostLedger(changed,digest),"journal altéré refusé");
var torn=store.Clone();var tornLedger=new HostLedger(torn,digest);torn.FailLedger=true;
try{tornLedger.Begin(Guid.NewGuid(),digest);throw new Exception("échec E/S attendu");}catch(IOException){Check(true,"échec injecté après ancre");}
Reject(()=>new HostLedger(torn,digest),"écriture partielle entre ancre et journal refusée");
Reject(()=>tornLedger.Begin(Guid.NewGuid(),digest),"instance non durable définitivement fermée");

var fenceStore = new MemoryStore();
var fenceLedger = new HostLedger(fenceStore, digest);
var ikeContext = Fixture.Context(new FixtureClock(), Guid.NewGuid()) with { Protocol = "ikev2" };
fenceLedger.Lease(ikeContext.LeaseId, ikeContext.ClientId, "opening", ikeContext);
Reject(() => fenceLedger.ReserveIkev2Generation(ikeContext.LeaseId), "bail IKEv2 non armable avant le stage durable");
fenceLedger.Lease(ikeContext.LeaseId, ikeContext.ClientId, "staged");
ulong firstFence = fenceLedger.ReserveIkev2Generation(ikeContext.LeaseId);
fenceLedger.Lease(ikeContext.LeaseId, ikeContext.ClientId, "active");
ulong nextFence = fenceLedger.ReserveIkev2Generation(ikeContext.LeaseId);
fenceLedger = new HostLedger(fenceStore, digest);
Check(nextFence > firstFence && fenceLedger.Unclosed.Single().Ikev2 == new LedgerIkev2Fence(nextFence, firstFence),
    "génération IKEv2 durable et précédente conservées pour nettoyage après reprise");
fenceLedger.Lease(ikeContext.LeaseId, ikeContext.ClientId, "closed");
Reject(() => fenceLedger.ReserveIkev2Generation(ikeContext.LeaseId), "génération d'un bail fermé non réutilisable");

var clock=new FixtureClock();var events=new ConcurrentQueue<string>();var policy=new FixtureAdmission(events);var provider=new FixtureTransport(cfg,clock,events);
var wgLedger = new HostLedger(new MemoryStore(), HostConfiguration.StateDigest(wireGuardOnly));
var wgProvider = new FixtureTransport(wireGuardOnly, clock, new());
await using (var wgHost = new HostCoordinator(wireGuardOnly, wgLedger, new FixtureAdmission(new()), wgProvider, clock, (_, _) => { }))
{
    var status = Reply(await wgHost.HandleAsync(new("protocols", Guid.NewGuid(), Guid.Empty), false, default));
    Check(status.ProtocolSelection is { Provisioned: ["wireguard"], Enabled: ["wireguard"] },
        "la passerelle dédiée publie uniquement WireGuard");
    var disable = new NativeBackendRequest("set-protocols", Guid.NewGuid(), Guid.Empty, ExpectedProtocolRevision: 1, EnabledProtocols: []);
    var disabled = Reply(await wgHost.HandleAsync(disable, true, default));
    Check(disabled.ProtocolSelection is { Revision: 2, Enabled: [] }, "retrait de WireGuard relu sur le courtier");
    var wgContext = Fixture.Context(clock, Guid.NewGuid()) with { DnsServers = ["192.168.77.53"] };
    var refusal = Reply(await wgHost.HandleAsync(new("open", Guid.NewGuid(), wgContext.LeaseId, wgContext), true, default));
    Check(refusal.State == "native-protocol-disabled" && wgProvider.Opens == 0, "aucun stage après désactivation");
    var enable = disable with { RequestId = Guid.NewGuid(), ExpectedProtocolRevision = 2, EnabledProtocols = ["wireguard"] };
    var enabled = Reply(await wgHost.HandleAsync(enable, true, default));
    Check(enabled.ProtocolSelection is { Revision: 3, Enabled: ["wireguard"] }, "réactivation WireGuard relue sur le courtier");
    foreach (string[] invalidDns in new string[][]
    {
        ["192.168.78.53"], ["192.168.77.53", "192.168.77.53"], ["192.168.77.053"], ["::1"],
        Enumerable.Range(1, 9).Select(i => $"192.168.77.{i}").ToArray()
    })
    {
        var denied = wgContext with { LeaseId = Guid.NewGuid(), DnsServers = invalidDns };
        var rejected = Reply(await wgHost.HandleAsync(new("open", Guid.NewGuid(), denied.LeaseId, denied), true, default));
        Check(!rejected.Success && wgProvider.Opens == 0 && wgLedger.Unclosed.Length == 0,
            "refus du DNS non autorisé avant création de la carte");
    }
    var opened = Reply(await wgHost.HandleAsync(new("open", Guid.NewGuid(), wgContext.LeaseId, wgContext), true, default));
    Check(opened.State == "staged" && wgProvider.OpenedProtocol == "wireguard", "WireGuard autorisé atteint le fournisseur");
    var active = wgContext with { ExpiresAt = clock.GetUtcNow().AddSeconds(50) };
    var confirm = new NativeBackendRequest("confirm", Guid.NewGuid(), active.LeaseId, active,
        wireGuardOnly.WireGuardFirstClientIp, wireGuardOnly.WireGuardGatewayIp);
    Check(Reply(await wgHost.HandleAsync(confirm, true, default)).Success, "DNS dans les préfixes conservé à la confirmation");
    var altered = active with { DnsServers = ["192.168.77.54"], ExpiresAt = active.ExpiresAt.AddSeconds(5) };
    var renew = confirm with { RequestId = Guid.NewGuid(), Operation = "renew", Context = altered };
    Check(!Reply(await wgHost.HandleAsync(renew, true, default)).Success && wgProvider.Renews == 0,
        "un changement DNS exige un nouveau bail");
    var closed = Reply(await wgHost.HandleAsync(new("close", Guid.NewGuid(), wgContext.LeaseId), true, default));
    Check(closed.Success && wgProvider.Closes == 1 && wgLedger.IsClosed(wgContext.LeaseId), "bail dédié fermé et journalisé");
}
var windowsStore = new MemoryStore();
var windowsLedger = new HostLedger(windowsStore, HostConfiguration.StateDigest(windowsIpsec));
await using (var windowsHost = new HostCoordinator(windowsIpsec, windowsLedger, new FixtureAdmission(new()),
    new FixtureTransport(windowsIpsec, clock, new()), clock))
{
    var selection = Reply(await windowsHost.HandleAsync(new("protocols", Guid.NewGuid(), Guid.Empty), false, default)).ProtocolSelection;
    Check(selection is { Provisioned: ["l2tp_ipsec"], Enabled: [] }, "L2TP Windows provisionné et désactivé avant choix Web");
}
var ikeProvider = new FixtureTransport(ikeOnly, clock, new());
var ikeStore = new MemoryStore();
var ikeLedger = new HostLedger(ikeStore, HostConfiguration.StateDigest(ikeOnly));
await using (var ikeHost = new HostCoordinator(ikeOnly, ikeLedger, new FixtureAdmission(new()), ikeProvider, clock))
{
    foreach (var protocol in new[] { "wireguard", "l2tp_ipsec" })
    {
        var disabled = Fixture.Context(clock, Guid.NewGuid()) with { Protocol = protocol };
        var denied = Reply(await ikeHost.HandleAsync(new("open", Guid.NewGuid(), disabled.LeaseId, disabled), true, default));
        Check(denied is { Success: false, State: "native-protocol-disabled" } &&
            ikeProvider.Opens == 0 && ikeLedger.Unclosed.Length == 0, protocol + " refusé avant le bail et le fournisseur");
    }
    var ike = Fixture.Context(clock, Guid.NewGuid()) with { Protocol = "ikev2" };
    var opened = Reply(await ikeHost.HandleAsync(new("open", Guid.NewGuid(), ike.LeaseId, ike), true, default));
    Check(opened is { Success: true, State: "staged" } && ikeProvider.OpenedProtocol == "ikev2",
        "IKEv2 atteint le fournisseur sélectionné sans repli");
    var conflicting = ike with { ClientId = "other-client", DnsServers = ["10.1.1.1"] };
    var deniedConflict = Reply(await ikeHost.HandleAsync(new("open", Guid.NewGuid(), conflicting.LeaseId, conflicting), true, default));
    Check(deniedConflict is { Success: false, State: "request-rejected" } && ikeProvider.Closes == 0 &&
        !ikeLedger.IsClosed(ike.LeaseId) && ikeLedger.Unclosed.Length == 1,
        "une ouverture refusée réutilisant un identifiant ne ferme pas le bail détenu");
    var foreignClose = Reply(await ikeHost.HandleAsync(new("close", Guid.NewGuid(), Guid.NewGuid()), true, default));
    Check(foreignClose is { Success: false, State: "lease-not-owned" } && ikeProvider.Closes == 0,
        "fermeture d'un bail étranger sans effet sur le bail détenu");
    var disable = new NativeBackendRequest("set-protocols", Guid.NewGuid(), Guid.Empty, ExpectedProtocolRevision: 1, EnabledProtocols: []);
    var inUse = Reply(await ikeHost.HandleAsync(disable, true, default));
    Check(inUse is { Success: false, State: "native-protocols-in-use" } && ikeProvider.Closes == 0,
        "la sélection ne coupe aucun bail existant");
    var closed = Reply(await ikeHost.HandleAsync(new("close", Guid.NewGuid(), ike.LeaseId), true, default));
    Check(closed.Success && ikeLedger.IsClosed(ike.LeaseId), "fermeture du bail IKEv2 avant changement de sélection");
    var protocols = Reply(await ikeHost.HandleAsync(new("protocols", Guid.NewGuid(), Guid.Empty), false, default));
    Check(protocols.ProtocolSelection is { Revision: 1, CanChange: true } read && read.Provisioned.SequenceEqual(["ikev2"]),
        "lecture locale de la sélection et du provisionnement");
    await RejectAsync(() => ikeHost.HandleAsync(disable with { RequestId = Guid.NewGuid() }, false, default),
        "écriture de sélection refusée hors SYSTEM");
    var missingProtocol = Reply(await ikeHost.HandleAsync(disable with { RequestId = Guid.NewGuid(), EnabledProtocols = ["wireguard"] }, true, default));
    Check(missingProtocol is { Success: false, State: "native-protocol-not-provisioned" },
        "protocole non provisionné refusé");
    var applied = Reply(await ikeHost.HandleAsync(disable with { RequestId = Guid.NewGuid() }, true, default));
    Check(applied.ProtocolSelection is { Revision: 2, Enabled.Length: 0 }, "désactivation appliquée et relue");
    var rejectedStale = Reply(await ikeHost.HandleAsync(disable with { RequestId = Guid.NewGuid(), EnabledProtocols = ["ikev2"] }, true, default));
    Check(rejectedStale is { Success: false, State: "native-protocols-changed" }, "ancienne révision de sélection refusée");
    var disabledAgain = Fixture.Context(clock, Guid.NewGuid()) with { Protocol = "ikev2" };
    var rejectedOpen = Reply(await ikeHost.HandleAsync(new("open", Guid.NewGuid(), disabledAgain.LeaseId, disabledAgain), true, default));
    Check(rejectedOpen is { Success: false, State: "native-protocol-disabled" } && ikeProvider.Opens == 1,
        "le changement Web s’applique avant la prochaine admission");
}
Check(new HostLedger(ikeStore, HostConfiguration.StateDigest(ikeOnly)).Protocols is { Revision: 2, Enabled.Length: 0 },
    "la sélection survit à la réouverture du journal");
var hostLedger=new HostLedger(new MemoryStore(),digest);
await using(var host=new HostCoordinator(cfg,hostLedger,policy,provider,clock,(_,_)=>{}))
{
    var statusRequest=new NativeBackendRequest("status",Guid.NewGuid(),Guid.Empty);
    var status=Reply(await host.HandleAsync(statusRequest,true,default));Check(status is{Success:true,State:"ready"},"ready seulement après initialisation des fournisseurs");
    var context=Fixture.Context(clock,Guid.NewGuid());var open=new NativeBackendRequest("open",Guid.NewGuid(),context.LeaseId,context);
    await RejectAsync(()=>host.HandleAsync(open,false,default),"mutation broker nonSYSTEM refusée");
    var openedBytes=await host.HandleAsync(open,true,default);var staged=Reply(openedBytes);
    Check(staged is{Success:true,State:"staged",Stage:not null}&&provider.Opens==1,"stage réel via frontière transport injectée");
    Check(policy.Permits==0&&policy.Bootstraps==1,"stage ne permet que le bootstrap");
    var competing=context with{LeaseId=Guid.NewGuid(),ClientId="clientOther",Protocol="ikev2"};
    var capacity=Reply(await host.HandleAsync(new("open",Guid.NewGuid(),competing.LeaseId,competing),true,default));
    Check(!capacity.Success&&capacity.State=="native-capacity-one-lease"&&provider.Opens==1,"une seule lease globale même entre protocoles");
    Check(provider.LastSecret!.All(b=>b==0),"secret fournisseur effacé après sérialisation");
    var retry=await host.HandleAsync(open,true,default);Check(retry.SequenceEqual(openedBytes)&&provider.Opens==1,"RetryOpen ne recrée pas de transport");
    var active=context with{ExpiresAt=clock.GetUtcNow().AddSeconds(50)};
    var confirmed=Reply(await host.HandleAsync(new("confirm",Guid.NewGuid(),context.LeaseId,active,"10.244.25.130",cfg.WireGuardGatewayIp),true,default));
    Check(confirmed is{Success:true,State:"active"}&&policy.Permits==1,"confirm de source native ouvre le LAN");
    clock.Advance(TimeSpan.FromSeconds(5));var fresh=active with{ExpiresAt=clock.GetUtcNow().AddSeconds(55)};
    var renewed=Reply(await host.HandleAsync(new("renew",Guid.NewGuid(),context.LeaseId,fresh,"10.244.25.130",cfg.WireGuardGatewayIp),true,default));
    Check(renewed is{Success:true,State:"active"}&&provider.Renews==1&&policy.Permits==2,"renew remplace la permission avec nouvelle échéance");
    var closed=Reply(await host.HandleAsync(new("close",Guid.NewGuid(),context.LeaseId),true,default));
    Check(closed is{Success:true,State:"closed"}&&hostLedger.IsClosed(context.LeaseId),"close actif durable");
    var ordered=events.ToArray();Check(Array.LastIndexOf(ordered,"permit.close")<Array.LastIndexOf(ordered,"transport.close"),"permissions fermées avant transport");
    await RejectAsync(()=>host.HandleAsync(open,true,default),"ancien RetryOpen ne remet pas un secret après fermeture");
    var stageContext=Fixture.Context(clock,Guid.NewGuid()) with{ClientId="client2"};
    _=await host.HandleAsync(new("open",Guid.NewGuid(),stageContext.LeaseId,stageContext),true,default);
    var stageClose=Reply(await host.HandleAsync(new("close",Guid.NewGuid(),stageContext.LeaseId),true,default));Check(stageClose.Success&&hostLedger.IsClosed(stageContext.LeaseId),"close d'un stage sans grant actif");
    var invalidContext=Fixture.Context(clock,Guid.NewGuid())with{DnsServers=["10.1.1.1"]};
    var denied=Reply(await host.HandleAsync(new("open",Guid.NewGuid(),invalidContext.LeaseId,invalidContext),true,default));Check(!denied.Success,"DNS non transposé refusé");
    var shutdown=Reply(await host.HandleAsync(new("prepare-shutdown",Guid.NewGuid(),Guid.Empty),true,default));Check(shutdown.State=="prepared-shutdown","préparation arrêt quiescente");
    Check(!Reply(await host.HandleAsync(new("status",Guid.NewGuid(),Guid.Empty),true,default)).Success,"pas ready après préparation arrêt");
    Check(!Reply(await host.HandleAsync(statusRequest,true,default)).Success,"status idempotent ne rejoue pas un ancien ready");
}

clock=new();events=new();policy=new(events);provider=new(cfg,clock,events) { FailObservation = true };hostLedger=new(new MemoryStore(),digest);
await using(var host=new HostCoordinator(cfg,hostLedger,policy,provider,clock,(_,_)=>{}))
{
    var ctx=Fixture.Context(clock,Guid.NewGuid());
    var failed=Reply(await host.HandleAsync(new("open",Guid.NewGuid(),ctx.LeaseId,ctx),true,default));
    Check(!failed.Success && provider.Opens==1 && provider.Closes==1 && hostLedger.IsClosed(ctx.LeaseId),
        "une ouverture partielle ayant créé son holder est toujours nettoyée");
}
clock=new();events=new();policy=new(events);provider=new(cfg,clock,events);hostLedger=new(new MemoryStore(),digest);
await using(var host=new HostCoordinator(cfg,hostLedger,policy,provider,clock,(_,_)=>{}))
{
    var ctx=Fixture.Context(clock,Guid.NewGuid());_=await host.HandleAsync(new("open",Guid.NewGuid(),ctx.LeaseId,ctx),true,default);
    var active=ctx with{ExpiresAt=clock.GetUtcNow().AddSeconds(50)};
    var mismatch=Reply(await host.HandleAsync(new("confirm",Guid.NewGuid(),ctx.LeaseId,active,"10.244.25.131",cfg.WireGuardGatewayIp),true,default));
    Check(!mismatch.Success&&policy.Permits==0&&provider.Closes==1,"source HTTP prétendue différente : aucun LAN, transport fermé");
}
clock=new();events=new();policy=new(events);provider=new(cfg,clock,events);hostLedger=new(new MemoryStore(),digest);
await using(var host=new HostCoordinator(cfg,hostLedger,policy,provider,clock,(_,_)=>{}))
{
    var ctx=Fixture.Context(clock,Guid.NewGuid());_=await host.HandleAsync(new("open",Guid.NewGuid(),ctx.LeaseId,ctx),true,default);
    clock.Advance(TimeSpan.FromSeconds(116));
    await Fixture.Until(()=>provider.Closes==1);
    Check(policy.Disposals>0&&hostLedger.IsClosed(ctx.LeaseId),"expiration monotone ferme bootstrap puis transport");
}
clock=new();events=new();policy=new(events);provider=new(cfg,clock,events);hostLedger=new(new MemoryStore(),digest);
await using(var host=new HostCoordinator(cfg,hostLedger,policy,provider,clock,(_,_)=>{}))
{
    var ctx=Fixture.Context(clock,Guid.NewGuid());_=await host.HandleAsync(new("open",Guid.NewGuid(),ctx.LeaseId,ctx),true,default);
    policy.Intact=false;await Fixture.Until(()=>provider.Closes==1);
    Check(!Reply(await host.HandleAsync(new("status",Guid.NewGuid(),Guid.Empty),true,default)).Success,"baseline perdue : gates fermées et ready false");
}
Console.WriteLine($"PASS HOST : {checks} assertions ciblées ; fournisseurs réseau/WFP simulés, DPAPI Windows réel ; aucun service, pilote, réseau ou serveur modifié.");

internal static class TestReply
{
    internal static NativeBackendReply Read(byte[]bytes){using var d=JsonDocument.Parse(bytes);return d.Deserialize<NativeBackendReply>(ManagedNativeContract.Json)!;}
}
internal sealed class MemoryStore:IHostLedgerStore
{
    internal readonly Dictionary<string,byte[]>Files=new(StringComparer.Ordinal);internal bool FailLedger;
    public bool Exists(string name)=>Files.ContainsKey(name);
    public byte[]Read(string name)=>(byte[])Files[name].Clone();
    public void Write(string name,byte[]bytes){if(name=="host-ledger.json"&&FailLedger){FailLedger=false;throw new IOException("fixture write failure");}Files[name]=(byte[])bytes.Clone();}
    public byte[]Protect(byte[]bytes)=>ProtectedData.Protect(bytes,null,DataProtectionScope.LocalMachine);
    public byte[]Unprotect(byte[]bytes)=>ProtectedData.Unprotect(bytes,null,DataProtectionScope.LocalMachine);
    internal MemoryStore Clone(){var result=new MemoryStore();foreach(var entry in Files)result.Files[entry.Key]=(byte[])entry.Value.Clone();return result;}
}
internal sealed class FixtureClock:TimeProvider
{
    private long ticks;public override long TimestampFrequency=>TimeSpan.TicksPerSecond;public override long GetTimestamp()=>Interlocked.Read(ref ticks);
    public override DateTimeOffset GetUtcNow()=>new DateTimeOffset(2026,11,10,22,0,0,TimeSpan.Zero).AddTicks(GetTimestamp());
    internal void Advance(TimeSpan amount)=>Interlocked.Add(ref ticks,amount.Ticks);
}
internal static class Fixture
{
    internal static NativeGatewayRuntimeConfig Config()=>new(HostConfiguration.Schema,ManagedNativeContract.Mode,Guid.NewGuid(),"LAB","hub","gateway.example.test","198.18.90.1","KermariaVpnNativeGateway-v1",@"C:\LAB_ONLY\host-unit",5093,new('A',40),"10.244.25.64/26","10.244.25.65","10.244.25.66","10.244.25.126","10.244.25.128/26","10.244.25.129","10.244.25.130","10.244.25.190",51820,@"C:\LAB_ONLY\wireguard.dll",new('A',64),"","","LAB_Borrowed","10.244.25.0/24",["10.244.25.0/30"]);
    internal static NativeBackendContext Context(TimeProvider clock,Guid id)=>new(id,"LAB","client1","hub","wireguard",Guid.NewGuid(),"S-1-5-21-1-2-3-1001",new('B',64),1,["192.168.77.0/24"],[],clock.GetUtcNow().AddSeconds(110),"198.18.90.2");
    internal static async Task Until(Func<bool> predicate){using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(5));while(!predicate())await Task.Delay(20,deadline.Token);}
}
internal sealed class FixtureAdmission(ConcurrentQueue<string>events):IHostAdmission
{
    internal bool Intact=true;internal int Bootstraps,Permits,Disposals;
    public void EnsureIntact(){if(!Intact)throw new UnauthorizedAccessException("fixture baseline gone");}
    public void EnsureLease(IDisposable lease){}
    public IDisposable Bootstrap(NativeHostCryptoBinding binding,IServerBootstrapAuthorization auth,TimeSpan ttl){auth.CheckBinding(Ipv4Prefix.Parse(binding.ClientIp+"/32"),binding.InterfaceLuid,new('B',64));Bootstraps++;events.Enqueue("bootstrap.open");return new Tracked(()=>{Disposals++;events.Enqueue("bootstrap.close");});}
    public IDisposable Permit(NativeHostCryptoBinding binding,NativeBackendContext ctx,IServerPeerAuthorization auth,TimeSpan ttl){auth.CheckBinding(Ipv4Prefix.Parse(binding.ClientIp+"/32"),binding.InterfaceLuid,ctx.ClientCertificateSha256);Permits++;events.Enqueue("permit.open");return new Tracked(()=>{Disposals++;events.Enqueue("permit.close");});}
    public void Dispose()=>events.Enqueue("policy.close");
    private sealed class Tracked(Action close):IDisposable{private int closed;public void Dispose(){if(Interlocked.Exchange(ref closed,1)==0)close();}}
}
internal sealed class FixtureTransport(NativeGatewayRuntimeConfig config,TimeProvider clock,ConcurrentQueue<string>events):INativeHostTransport
{
    internal int Opens,Closes,Renews;internal byte[]?LastSecret;
    internal bool FailObservation;
    internal string? OpenedProtocol;
    public void EnsureRuntimeReady(){}
    public Task<NativeHostTransportOpen>OpenAsync(NativeBackendContext ctx,CancellationToken token)
    {
        Opens++;
        OpenedProtocol = ctx.Protocol;
        events.Enqueue("transport.open");
        if (ctx.Protocol == "ikev2")
            return Task.FromResult(new NativeHostTransportOpen(ctx.LeaseId,
                new(config.RasGatewayIp, config.RasPoolPrefix, null, 500, config.ServerCertificateThumbprint, null, null, null, [])));
        LastSecret = Enumerable.Repeat((byte)7, 32).ToArray();
        return Task.FromResult(new NativeHostTransportOpen(ctx.LeaseId,
            new(config.WireGuardGatewayIp, config.WireGuardPoolPrefix, config.WireGuardFirstClientIp, 51820,
                config.ServerCertificateThumbprint, null, null, Convert.ToBase64String(new byte[32]), LastSecret)));
    }
    public Task<NativeHostCryptoBinding?> ObserveAsync(object holder, string? client, CancellationToken token)
    {
        if (FailObservation) throw new IOException("fixture observation failure");
        return Task.FromResult<NativeHostCryptoBinding?>(OpenedProtocol == "ikev2" ? null :
            new((Guid)holder, config.WireGuardFirstClientIp, config.WireGuardGatewayIp, 1,
                new Guid("11111111-1111-1111-1111-111111111111"), "wireguard", "fixture-crypto-owned", true, true, clock.GetUtcNow()));
    }
    public Task ConfirmAsync(object holder,NativeBackendContext ctx,NativeHostCryptoBinding binding,CancellationToken token){events.Enqueue("transport.confirm");return Task.CompletedTask;}
    public Task RenewAsync(object holder,NativeBackendContext ctx,NativeHostCryptoBinding binding,CancellationToken token){Renews++;events.Enqueue("transport.renew");return Task.CompletedTask;}
    public Task CloseAsync(object holder,CancellationToken token){Interlocked.Increment(ref Closes);events.Enqueue("transport.close");return Task.CompletedTask;}
    public ValueTask DisposeAsync()=>ValueTask.CompletedTask;
}



