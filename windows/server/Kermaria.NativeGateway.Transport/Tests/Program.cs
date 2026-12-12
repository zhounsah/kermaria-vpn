using System.Net;
using Kermaria.NativeGateway.Transport;
using Kermaria.Rras;

int checks = 0;
void Check(bool value, string name) { if (!value) throw new Exception(name); checks++; }
void Reject(Action action, string name) { try { action(); } catch (ArgumentException) { checks++; return; } throw new Exception(name); }
var role = new RoleConfigurer(new Inventory());
var config = new RrasRoleConfiguration("hub-explicit", [RrasTransportProtocol.Ikev2, RrasTransportProtocol.L2tpIpsec],
    [new(IPAddress.Parse("10.244.25.1"), IPAddress.Parse("10.244.25.20"))]);
var plan = role.Plan(config);
Check(plan.Protocols.Count == 2 && plan.SharedHubAddressRanges.Count == 1 && !plan.Applied, "single shared explicit plan");
Reject(() => role.Plan(config with { SharedHubAddressRanges = [] }), "no default pool");
Reject(() => role.Plan(config with { Protocols = [RrasTransportProtocol.Ikev2, RrasTransportProtocol.Ikev2] }), "duplicates");
Reject(() => role.Plan(config with { SharedHubAddressRanges = [new(IPAddress.Parse("10.0.0.9"), IPAddress.Parse("10.0.0.1"))] }), "reverse");
Reject(() => role.Plan(config with { SharedHubAddressRanges = [new(IPAddress.Parse("10.0.0.1"), IPAddress.Parse("192.168.0.1"))] }), "cross public space");
Reject(() => role.Plan(config with { SharedHubAddressRanges = [config.SharedHubAddressRanges[0], config.SharedHubAddressRanges[0]] }), "overlap");
var identity = new RrasReportedIdentity("test", "LAB");
var id = Guid.NewGuid();
var row = new RrasConnectionCoordinates(id, new(1, 2, Guid.NewGuid()), IPAddress.Parse("10.244.25.1"), IPAddress.Parse("10.244.25.2"), RrasTransportProtocol.Ikev2);
var projection = new ProjectionSnapshot(SessionReadStatus.Available, [new(RrasProjectionProtocol.Ikev2, 2, 0x10) { SessionId = id, Identity = identity, RawQuarantineState = 0 }], null);
var snapshot = new RrasCoordinatesSnapshot(projection, [row], DateTimeOffset.UtcNow);
ConnectionCorrelationResult Match(RrasCoordinatesSnapshot value, RrasConnectionCoordinates? expected = null) =>
    new MprAdminConnectionCorrelation(() => value, TimeProvider.System).ReadAndMatch(expected ?? row, identity, TimeSpan.FromSeconds(5));
var match = Match(snapshot);
Check(match.Status == ConnectionCorrelationStatus.DiagnosticMatch && !match.AdmissionEnabled && !match.KerberosAuthenticated, "diagnostic is never admission");
Check(Match(snapshot with { Connections = [] }).Status == ConnectionCorrelationStatus.MissingCoordinates, "missing native fields");
Check(Match(snapshot with { Connections = [row, row] }).Status == ConnectionCorrelationStatus.Ambiguous, "duplicate ID");
Check(Match(snapshot, row with { Interface = row.Interface with { Luid = 3 } }).Status == ConnectionCorrelationStatus.Mismatch, "interface changed");
Check(Match(snapshot, row with { SessionId = Guid.NewGuid() }).Status == ConnectionCorrelationStatus.Unavailable, "IP alone insufficient");
Check(Match(snapshot, row with { Protocol = RrasTransportProtocol.L2tpIpsec }).Status == ConnectionCorrelationStatus.Unavailable, "no PPP to L2TP inference");
Check(Match(snapshot with { CapturedAt = DateTimeOffset.UtcNow.AddMinutes(-1) }).Status == ConnectionCorrelationStatus.Stale, "stale");
Check(Match(snapshot with { CapturedAt = DateTimeOffset.UtcNow.AddMinutes(1) }).Status == ConnectionCorrelationStatus.Stale, "future");
Check(Match(snapshot, row with { ClientAddress = IPAddress.Parse("8.8.8.8") }).Status == ConnectionCorrelationStatus.InvalidRequest, "public address refused");
var apply = new RrasRoleApplyRequest(config, "KVP-WIN-GW", Guid.NewGuid(), RrasRoleOperation.InitializeVpnRole,
    RrasIpsecPolicy.Aes256Sha256Group14NoPfs, 4, 4, "fixture-operation", "fixture-rollback");
role.ValidateApplyRequest(apply);
checks++;
Reject(() => role.ValidateApplyRequest(apply with { ExpectedSmbiosId = Guid.Empty }), "no unpinned target");
Reject(() => role.ValidateApplyRequest(apply with { Ikev2Ports = 0 }), "no incompatible port policy");
Reject(() => role.ValidateApplyRequest(apply with { RollbackPlanReference = "" }), "no missing rollback reference");
checks += NativeDecoderTests.Run();
checks += LifecycleTests.Run();
checks += AuthenticationGuardTests.Run();
checks += PppIpv4NegotiatorTests.Run();
checks += MsChapV2Tests.Run();
checks += L2tpControlTests.Run();
checks += PppCoordinatorTests.Run();
checks += L2tpKernelObservationTests.Run();
Check(ExclusiveProtocolGate.TargetCounts("ikev2")== (1,0),"One IKE uniquement");
Check(ExclusiveProtocolGate.TargetCounts("l2tp_ipsec")== (0,1),"One L2TP uniquement");
Check(ExclusiveProtocolGate.TargetCounts("wireguard")== (0,0),"WG ferme les deux RAS");
Reject(()=>ExclusiveProtocolGate.TargetCounts("auto"),"protocole implicite refusé");
var gatePlan=new RrasTransportPlan("KVP-WIN-GW",Guid.NewGuid(),"hub-lab","10.254.87.0/26","10.254.87.1",500,1701,new string('A',40),"LAB_ONLY","10.254.87.0/24");
var gateOptions=new ExclusiveProtocolGateOptions(gatePlan,"owned-lab",1,"ike-native","l2tp-native"){PrivateStateRoot=@"C:\LAB_ONLY\state"};
ExclusiveProtocolGate.VerifyNativeCounts(new([new("vpn","ike","ike-native",0)],0,DateTimeOffset.UtcNow),gateOptions,1,0);checks++;
bool CountRejected(RrasRoleSnapshot value,int ike,int l2tp){try{ExclusiveProtocolGate.VerifyNativeCounts(value,gateOptions,ike,l2tp);return false;}catch(InvalidOperationException){return true;}}
Check(CountRejected(new([new("vpn","ike","ike-native",0),new("vpn","l2tp","l2tp-native",0)],0,DateTimeOffset.UtcNow),1,0),"autre protocole natif refuse");
Check(CountRejected(new([new("vpn","pptp","other",0)],0,DateTimeOffset.UtcNow),0,0),"autre listener natif refuse");
Console.WriteLine($"PASS {checks} contrôles synthétiques ; cryptographie Windows CNG, aucune mutation OS.");

sealed class Inventory : IRrasInventory { public RrasInventory Read() => new(ServiceObservation.Stopped, null); }
