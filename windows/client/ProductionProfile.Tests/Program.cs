using System.Text.Json;
using Kermaria.Agent;

int count = 0;
void Check(bool condition, string message) { count++; if (!condition) throw new Exception(message); }
void Reject(ProductionProfileDraft value, string field) { Check(!value.TryConvert(out var p, out var h, out var errors) && p is null && h is null && errors.Contains(field), field); }
var root = Path.GetFullPath(args.Length > 0 ? args[0] : throw new Exception("Worktree path required"));
var source = "docs/evidence/reprise-9443-install-authority-20261115/public-machine-facts-20261115-1326.json";
var observed = ProductionProfileDraft.ImportPublicFacts(File.ReadAllText(Path.Combine(root, source)), source);
Check(observed.TlsEndpoints is [{ Address: null, Port: 9443 }] && observed.ReportedServerSanIpAddresses is ["192.168.100.225"], "certificate SAN is not an observed listener endpoint");
Check(observed.ServerCertificateSha256 == "CAB32FF8AE6C463911CB72E5089A2329EA64E30F0075D3CB26B3172EBEC0D113", "server fingerprint");
Check(observed.ClientSha256 == "B0E4E6183D87F0D5AAD3ED1E006AFC97ACED194F605A9AB0BF45538A12E19F8C", "client fingerprint");
Check(observed.ReportedServerCommonName == "KERMARIA-SRV-25.home.bzh" && observed.ServerName is null && observed.ConfirmedServerSanDnsNames is null, "CN is not confirmed SAN");
Check(observed.RootSha256 is null && observed.NetworkProposal is { Routes: null, Acl: null, DnsServers: null, RoutesProvenance: null, DnsProvenance: null, AclProvenance: null }, "unknown data remains null");
Check(!observed.Admission && !observed.IsPolicy && !observed.NativeValidated && observed.ProfileHash is null && observed.ChainRevocationModeReported == "NoCheck", "NoCheck is not native qualification");
Reject(observed, "AuthorizationReferences");
var valid = new ProductionProfileDraft {
    Id="example", DisplayName="Example", Organization="example", Hub="example", AdapterName="example", RuntimeTrustScope="PREPRODUCTION_CANDIDATE",
    TlsEndpoints=[new("192.0.2.10",9443)], ServerName="vpn.example.test", ConfirmedServerSanDnsNames=["vpn.example.test"],
    LocalIp="10.7.0.2", PeerIp="10.7.0.1", TransportLocalIp="192.0.2.11", LocalMac="020000000001", PeerMac="020000000002",
    Port=1, Vlan=2, Revision=1, RootSha256=new string('A',64), ServerCertificateSha256=new string('B',64), ClientSha256=new string('C',64),
    NetworkProposal=new() { Routes=[], DnsServers=[], Acl=[], RoutesProvenance="fixture", DnsProvenance="fixture", AclProvenance="fixture" }, NetworkAccessRequired=false, Authorizations=new("owner-ref","policy-ref","admission-ref","grant-ref","public-key-ref")
};
Check(valid.TryConvert(out var profile, out var hash, out var errors) && profile is not null && hash == InstalledPolicy.Hash(profile) && errors.Length == 0, "complete profile conversion");
Check(!valid.Admission && !valid.NativeValidated && !valid.IsPolicy, "complete data is not authorization proof");
Check(profile!.TlsServerCertificateSha256 == valid.ServerCertificateSha256 && profile.DeploymentScope == "PREPRODUCTION_CANDIDATE", "profile retains server identity and strict scope");
var inspected = ProductionProfileReview.Inspect(JsonSerializer.SerializeToUtf8Bytes(new { Mode="ACTIVE_CANDIDATE", Profiles=new[] { profile } }),profile.Id);
Check(inspected.TypedHash == hash && inspected.TcpPort == 9443, "review hashes the same pinned active profile");
Check(InstalledPolicy.Hash(profile with { TlsServerCertificateSha256 = new string('D', 64) }) != hash, "server pin bound to profile hash");
Check(!JsonSerializer.Serialize(profile with { TlsServerCertificateSha256 = null }).Contains("TlsServerCertificateSha256"), "legacy profile serialization unchanged");
try { _ = ActiveTlsSelection.ProfileEndpoints(profile with { TlsServerCertificateSha256 = "bad" }); throw new Exception("invalid pin accepted"); } catch (InvalidDataException) { }
try { _ = WssDataTransport.ProfileEndpoint(profile with { WssEndpoint = new Uri("wss://vpn.example.test:9443/kermaria/data/v1") }); throw new Exception("WSS bypassed pin"); } catch (InvalidDataException) { }
Reject(valid with { RuntimeTrustScope=null }, "RuntimeTrustScope");
Reject(valid with { RuntimeTrustScope="PRODUCTION" }, "RuntimeTrustScope");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",443)] }, "TlsEndpoints9443");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",8443)] }, "TlsEndpoints9443");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",9443),new("192.0.2.12",443)] }, "TlsEndpoints9443");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",9443),new("192.0.2.11",9443)] }, "TransportAddresses");
var fallback = valid with { TlsEndpoints=[new("192.0.2.10",9443),new("192.0.2.12",9443)] };
Check(fallback.TryConvert(out _,out _,out _), "explicit 9443 fallback");
Reject(valid with { TlsEndpoints=[] }, "TlsEndpoints9443");
Reject(valid with { LocalIp="999.1.1.1" }, "VpnAddresses");
Reject(valid with { PeerIp="10.7.0.5" }, "VpnPair");
Reject(valid with { NetworkProposal=valid.NetworkProposal! with { Routes=null } }, "Routes");
Reject(valid with { NetworkAccessRequired=null }, "NetworkAccessRequired");
Reject(valid with { NetworkProposal=valid.NetworkProposal! with { Routes=[new("10.1.2.3/24","10.7.0.1")] } }, "Routes");
Reject(valid with { NetworkProposal=valid.NetworkProposal! with { DnsServers=["127.0.0.1"] } }, "DnsServers");
Reject(valid with { NetworkProposal=valid.NetworkProposal! with { Acl=[new("allow","10.1.0.0/16","tcp",0)] } }, "Acl");
Reject(valid with { NetworkProposal=valid.NetworkProposal! with { Acl=[new("grant","10.1.0.0/16","tcp",443)] } }, "Acl");
Reject(valid with { NetworkProposal=valid.NetworkProposal! with { Routes=[new("10.1.0.0/16","10.7.0.1")] } }, "NetworkRightsNotRepresentableWithoutVerifiedRuntimeGrant");
Reject(valid with { NetworkProposal=valid.NetworkProposal! with { DnsProvenance=null } }, "NetworkProposalProvenance");
var proposal = valid.NetworkProposal! with { Routes=[new("10.1.0.0/16","10.7.0.1")], DnsServers=["10.1.0.53"], Acl=[new("allow","10.1.0.0/16","tcp",443)] };
var proposed = valid with { NetworkProposal=proposal };
Reject(proposed, "NetworkRightsNotRepresentableWithoutVerifiedRuntimeGrant");
var roundTrip = JsonSerializer.Deserialize<ProductionProfileDraft>(JsonSerializer.Serialize(proposed))!;
Check(roundTrip.NetworkProposal is { RoutesProvenance: "fixture", DnsProvenance: "fixture", AclProvenance: "fixture", Routes.Length: 1, DnsServers.Length: 1, Acl.Length: 1 } && roundTrip.NetworkProposal.Routes[0].Prefix == "10.1.0.0/16" && roundTrip.NetworkProposal.DnsServers[0] == "10.1.0.53" && !roundTrip.Admission, "proposal survives serialization and is not a grant");
Reject(valid with { ServerName="other.example.test" }, "ConfirmedServerSanDnsName");
Reject(valid with { Authorizations=valid.Authorizations! with { AuthorityPublicKeyReference=null } }, "AuthorizationReferences");
if (args.Length > 1 && args[1] == "--generate") {
    var directory = Path.Combine(root,"docs/evidence/sprint-first-qualification-20261115/profile");
    Directory.CreateDirectory(directory);
    File.WriteAllText(Path.Combine(directory,"production-profile-draft-public.json"), JsonSerializer.Serialize(observed, new JsonSerializerOptions { WriteIndented=true }).Replace("\r\n", "\n") + "\n");
}
Console.WriteLine($"PASS {count} targeted assertions; no native validation");
