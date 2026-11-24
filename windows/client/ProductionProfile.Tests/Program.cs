using System.Text.Json;
using Kermaria.Agent;

int count = 0;
void Check(bool condition, string message) { count++; if (!condition) throw new Exception(message); }
void Reject(ProductionProfileDraft value, string field) { Check(!value.TryConvert(out var p, out var h, out var errors) && p is null && h is null && errors.Contains(field), field); }
var observed = ProductionProfileDraft.ImportPublicFacts("""{"schema":"kermaria-public-machine-observations-v1","reportedAt":"fixture","machines":{"server":{"certificate":{"san":{"ipAddressesReported":["192.0.2.1"]},"subjectCommonName":"vpn.example.test","derSha256":"BBBB","chainRevocationMode":"NoCheck"}},"client":{"certificate":{"derSha256":"CCCC"}}}}""", "fixture");
Check(observed.TlsEndpoints is null && observed.ReportedServerSanIpAddresses is ["192.0.2.1"], "certificate SAN is not a listener endpoint");
Check(observed.ReportedServerCommonName == "vpn.example.test" && observed.ServerName is null && observed.ConfirmedServerSanDnsNames is null, "CN is not confirmed SAN");
Check(observed.RootSha256 is null && observed.NetworkProposal is { Routes: null, Acl: null, DnsServers: null }, "unknown data remains null");
Check(!observed.Admission && !observed.IsPolicy && !observed.NativeValidated && observed.ProfileHash is null, "facts are not authorization");
Reject(observed, "AuthorizationReferences");
Reject(new ProductionProfileDraft(), "TlsEndpoints");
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
Check((valid with { RuntimeTrustScope="OWNER_SCOPE" }).TryConvert(out var ownerProfile, out _, out _), "owner defined scope accepted");
Reject(valid with { RuntimeTrustScope="bad scope" }, "RuntimeTrustScope");
Reject(valid with { RuntimeTrustScope="LAB_ONLY" }, "RuntimeTrustScope");
try { CandidateVpnRevocation.Load(profile with { DeploymentScope=null, LabAuthorization=null }); throw new Exception("null commercial scope accepted"); } catch (InvalidDataException) { }
var ownerInspection = ProductionProfileReview.Inspect(JsonSerializer.SerializeToUtf8Bytes(new { Mode="ACTIVE_CANDIDATE", Profiles=new[] { ownerProfile } }), ownerProfile!.Id);
Check(ownerInspection.Id == ownerProfile.Id, "review accepts owner scope");
var trust = new CandidateVpnTrust("kermaria-candidate-trust-v1", "OWNER_SCOPE", ownerProfile.RootSha256, "http://crl.example.test/list", "fixture-checkpoint");
CandidateVpnRevocation.ValidateTrust(ownerProfile, trust);
void RejectTrust(L3ActiveProfile p, CandidateVpnTrust t, string name) { try { CandidateVpnRevocation.ValidateTrust(p, t); throw new Exception(name); } catch (InvalidDataException) { count++; } }
RejectTrust(ownerProfile, trust with { Scope="OTHER" }, "scope mismatch accepted");
RejectTrust(ownerProfile, trust with { IssuerSha256=new string('D',64) }, "issuer mismatch accepted");
RejectTrust(ownerProfile, trust with { IssuerSha256=new string('Z',64) }, "invalid issuer accepted");
RejectTrust(ownerProfile, trust with { CrlUrl="http://user@crl.example.test/list" }, "userinfo accepted");
RejectTrust(ownerProfile, trust with { CrlUrl="http://crl.example.test/list#fragment" }, "fragment accepted");
RejectTrust(ownerProfile with { DeploymentScope=null }, trust, "missing scope accepted");
RejectTrust(ownerProfile, trust with { CheckpointDirectory="" }, "missing checkpoint accepted");

Check((valid with { TlsEndpoints=[new("192.0.2.10",443)] }).TryConvert(out _,out _,out _), "owner port 443");
Check((valid with { TlsEndpoints=[new("192.0.2.10",8443)] }).TryConvert(out _,out _,out _), "owner port 8443");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",0)] }, "TlsEndpoints");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",65536)] }, "TlsEndpoints");
var service = valid with { TlsEndpoints=[new("192.0.2.10",443),new("192.0.2.10",9443)] };
Check(service.TryConvert(out var serviceProfile, out var serviceHash, out _) &&
    serviceProfile is { TransportRemoteIp: "192.0.2.10", TransportRemotePort: 443 } &&
    ActiveTlsSelection.ProfileEndpoints(serviceProfile).Select(endpoint => (int)endpoint.Port).SequenceEqual(new[] { 443, 9443 }) &&
    serviceProfile.TlsServerCertificateSha256 == valid.ServerCertificateSha256 &&
    serviceHash == InstalledPolicy.Hash(serviceProfile), "ordered endpoints and pin are included in the converted profile");
Check(serviceProfile is not null &&
    InstalledPolicy.Hash(serviceProfile with { TlsEndpoints = [new("192.0.2.10", 443), new("192.0.2.10", 8443)] }) != serviceHash,
    "changing the fallback endpoint changes the profile hash");
Check((service with { TlsEndpoints = [.. service.TlsEndpoints!.Reverse()] }).TryConvert(out _, out var reversedHash, out _) &&
    reversedHash != serviceHash, "changing endpoint order changes the profile hash");
var pinnedFallback = service with { TlsEndpoints = [service.TlsEndpoints![0], service.TlsEndpoints[1] with { ServerCertificateSha256 = new string('D', 64) }] };
Check(pinnedFallback.TryConvert(out var pinnedProfile, out var pinnedHash, out _) && pinnedProfile is not null &&
    ActiveTlsSelection.ProfileEndpoints(pinnedProfile)[1].ServerCertificateSha256 == new string('D', 64) &&
    pinnedHash != serviceHash, "an explicit fallback pin is bound to the profile");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",443),new("192.0.2.10",443)] }, "TlsEndpoints");
Check(ActiveTlsSelection.ProfileEndpoints(profile with { TransportRemotePort=443, TlsEndpoints=[new("192.0.2.10",443)] }).Single().Port == 443, "selector honors owner port");
Check(ActiveTlsSelection.ProfileEndpoints(profile with { TransportRemotePort=8443, TlsEndpoints=[new("192.0.2.10",8443)] }).Single().Port == 8443, "selector honors alternate owner port");
Reject(valid with { TlsEndpoints=[new("192.0.2.10",9443),new("192.0.2.11",9443)] }, "TransportAddresses");
var fallback = valid with { TlsEndpoints=[new("192.0.2.10",9443),new("192.0.2.12",9443)] };
Check(fallback.TryConvert(out _,out _,out _), "explicit 9443 fallback");
Reject(valid with { TlsEndpoints=[] }, "TlsEndpoints");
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
var tap = profile with { EthernetDhcp=true, LocalIp="", PeerIp="", PeerMac="", ClientSha256="", Authentication="DirectoryPassword" };
var tapRoundTrip = JsonSerializer.Deserialize<L3ActiveProfile>(JsonSerializer.Serialize(tap))!;
L3ActiveSession.ValidateAddressingLayer(tapRoundTrip, 2);
Check(tapRoundTrip.EthernetDhcp && InstalledPolicy.Hash(tapRoundTrip)==InstalledPolicy.Hash(tap), "signed TAP DHCP profile round trip");
Check(!JsonSerializer.Serialize(profile).Contains("EthernetDhcp"), "legacy profile serialization stays unchanged");
foreach(var (candidate,layer) in new[]{(tap,(byte)3),(tap with {LocalIp="10.7.0.2"},(byte)2)})
{
    try { L3ActiveSession.ValidateAddressingLayer(candidate,layer); throw new Exception("invalid TAP DHCP profile accepted"); }
    catch(InvalidDataException){ count++; }
}
Console.WriteLine($"PASS {count} targeted assertions; no native validation");
