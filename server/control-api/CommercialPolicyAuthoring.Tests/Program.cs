using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

if (args is ["--subject-network-dto"])
{
    foreach (var options in new[] { new JsonSerializerOptions(JsonSerializerDefaults.Web), new JsonSerializerOptions { PropertyNamingPolicy=JsonNamingPolicy.SnakeCaseLower } })
    {
        string field=options.PropertyNamingPolicy==JsonNamingPolicy.SnakeCaseLower?"subject_networks":"subjectNetworks";
        var oldRouter=new CommercialPolicyAuthoringApi.Router([],[]);
        using var legacy=JsonDocument.Parse(JsonSerializer.Serialize(oldRouter,options));
        if (legacy.RootElement.TryGetProperty(field,out _)) throw new Exception("Unexpected legacy subject networks");
        var router=oldRouter with { SubjectNetworks=[new("fixture-hub",1,"local:0123456789abcdef0123456789abcdef",
            [new("10.2.0.0/24","10.1.0.1")], [new("fixture.example", ["10.2.0.53"])])] };
        string json=JsonSerializer.Serialize(router,options);
        using var doc=JsonDocument.Parse(json);
        if (doc.RootElement.GetProperty(field).GetArrayLength()!=1) throw new Exception("Subject network missing");
        var decoded=JsonSerializer.Deserialize<CommercialPolicyAuthoringApi.Router>(json,options)!;
        if (decoded.SubjectNetworks is not [{ HubId:"fixture-hub", PortId:1, Routes:[{ Prefix:"10.2.0.0/24", NextHop:"10.1.0.1" }],
            Dns:[{ Suffix:"fixture.example", Servers:["10.2.0.53"] }] }])
            throw new Exception("Subject network DTO roundtrip failed");
        bool signed = options.PropertyNamingPolicy == JsonNamingPolicy.SnakeCaseLower;
        string peerLimits = signed ? "routed_peer_limits" : "routedPeerLimits";
        string outbound = signed ? "from_subject_frames_per_second" : "fromSubjectFramesPerSecond";
        string inbound = signed ? "to_subject_frames_per_second" : "toSubjectFramesPerSecond";
        if (doc.RootElement.GetProperty(field)[0].TryGetProperty(peerLimits, out _))
            throw new Exception("Unexpected default routed peer limit");
        var hostRoute = decoded.SubjectNetworks[0] with { Routes=[new("10.2.0.53/32","10.1.0.1")],
            RoutedPeerLimits=[new("10.2.0.53","peer-hub",2,"local:22222222222222222222222222222222",2000)] };
        var withQuota = decoded with { SubjectNetworks=[hostRoute] };
        var rawQuota = JsonSerializer.SerializeToNode(withQuota, options)!;
        var cap = rawQuota[field]![0]![peerLimits]![0]!;
        if (cap[inbound] is not null || cap[outbound]?.GetValue<uint>() != 2000 ||
            rawQuota.Deserialize<CommercialPolicyAuthoringApi.Router>(options)?.SubjectNetworks is not
                [{ Routes:[{ Prefix:"10.2.0.53/32" }], RoutedPeerLimits:[{
                    PeerAddress:"10.2.0.53", PeerHubId:"peer-hub", PeerPortId:2,
                    FromSubjectFramesPerSecond:2000, ToSubjectFramesPerSecond:null }] }])
            throw new Exception("Routed peer limit did not roundtrip independently of route and DNS");
        cap[outbound] = "2000";
        try
        {
            rawQuota.Deserialize<CommercialPolicyAuthoringApi.Router>(options);
            throw new Exception("Routed peer cap accepted a JSON string");
        }
        catch (JsonException) { }
    }
    Console.WriteLine("PASS subject network and routed peer budget DTO, web and signed JSON; default fields absent.");
    return;
}

if (args is ["--subject-network-transition"])
{
    const string before = """
        {"version":2,"lab_only":false,"organization_id":"org","revision":4,"issued_at":10,"expires_at":100,
        "max_sessions":4,"queue_capacity":8,"router":{"interfaces":[{"id":"a"},{"id":"b"}],"permits":[]},
        "rules":[{"from_port":1,"to_port":2}],"subject_bindings":[{"port_id":1}]}
        """;
    byte[] Bytes(JsonNode value) => JsonSerializer.SerializeToUtf8Bytes(value);
    var beforeNetworkChange = JsonNode.Parse(before)!;
    var updated = beforeNetworkChange.DeepClone();
    updated["revision"] = 5;
    updated["issued_at"] = 20;
    updated["router"]!["subject_networks"] = JsonNode.Parse("""
        [{"hub_id":"a","port_id":1,"subject_sid":"fixture","routes":[{"prefix":"10.2.0.53/32","next_hop":"10.1.0.1"}],
        "dns":[{"suffix":"fixture.example","servers":["10.2.0.53"]}]}]
        """);
    void Expect(JsonNode earlier, JsonNode later, EngineProvisionApi.SubjectNetworkTransition kind, ulong now = 25)
    {
        if (EngineProvisionApi.ClassifySubjectNetworkTransition(Bytes(earlier), Bytes(later), now) != kind)
            throw new InvalidOperationException("The administration API misclassified the live L3 policy delta");
    }
    Expect(beforeNetworkChange, updated, EngineProvisionApi.SubjectNetworkTransition.LiveSuccessor);
    var changeDns = updated.DeepClone();
    changeDns["revision"] = 6;
    changeDns["router"]!["subject_networks"]![0]!["dns"]![0]!["suffix"] = "new.fixture.example";
    Expect(updated, changeDns, EngineProvisionApi.SubjectNetworkTransition.LiveSuccessor);
    var window = updated.DeepClone();
    window["revision"] = 6;
    window["router"]!["subject_networks"]![0]!["routed_peer_limits"] = JsonNode.Parse("""
        [{"peer_address":"10.2.0.53","peer_hub_id":"b","peer_port_id":2,
          "peer_subject_sid":"local:22222222222222222222222222222222",
          "from_subject_frames_per_second":2000}]
        """);
    Expect(updated, window, EngineProvisionApi.SubjectNetworkTransition.LiveSuccessor);
    var withdrawn = beforeNetworkChange.DeepClone();
    withdrawn["revision"] = 6;
    withdrawn["issued_at"] = 20;
    Expect(updated, withdrawn, EngineProvisionApi.SubjectNetworkTransition.LiveSuccessor);
    Expect(beforeNetworkChange, updated, EngineProvisionApi.SubjectNetworkTransition.RefusedSuccessor, 100);
    var gap = updated.DeepClone(); gap["revision"] = 7;
    Expect(beforeNetworkChange, gap, EngineProvisionApi.SubjectNetworkTransition.RefusedSuccessor);
    var mixed = updated.DeepClone(); mixed["max_sessions"] = 5;
    Expect(beforeNetworkChange, mixed, EngineProvisionApi.SubjectNetworkTransition.Other);
    Console.WriteLine("PASS live L3 administration classification: activation, DNS, withdrawal; refusal for expired/gapped predecessor and mixed scope.");
    return;
}

if (args is ["--site-interface-forwarding", var indexText, var expectedText])
{
    if (!OperatingSystem.IsWindowsVersionAtLeast(6, 0, 6000)) throw new PlatformNotSupportedException();
    if (!int.TryParse(indexText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int index) ||
        !bool.TryParse(expectedText, out bool expected)) throw new ArgumentException("Supply an IPv4 interface index and its expected forwarding state.");
    bool actual = WindowsSiteRoute.IsIPv4ForwardingEnabled(index);
    if (actual != expected) throw new InvalidOperationException($"IPv4 forwarding on interface {index}: expected {expected}, observed {actual}.");
    Console.WriteLine($"PASS Windows IPv4 forwarding on interface {index}: {actual}.");
    return;
}

if (args is ["--site-route-readonly"])
{
    if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
    var local = System.Net.IPAddress.Loopback;
    var peer = System.Net.IPAddress.Parse("127.0.0.2");
    var loopback = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().Single(item =>
        item.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback &&
        item.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(local)));
    var plan = WindowsSiteRoute.Plan("10.99.0.0/24", peer, loopback.Name, local, Guid.NewGuid());
    if (plan.Index != loopback.GetIPProperties().GetIPv4Properties().Index || plan.Luid == 0 || plan.NextHop != peer.ToString())
        throw new InvalidOperationException("The read-only loopback WAN route was not confirmed.");
    Console.WriteLine("PASS GetBestRoute2 on Windows loopback. No route was written.");
    return;
}

if (args.Contains("--site-transit-guard", StringComparer.Ordinal))
{
    SiteTransitGuardTests.Run();
    return;
}

if (args.Contains("--engine-preflight-diagnostics", StringComparer.Ordinal))
{
    EnginePreflightDiagnosticsTests.Run();
    return;
}

if (args.Contains("--confirmed-rights-receipt", StringComparer.Ordinal))
{
    ConfirmedRightsReceiptTests.Run();
    return;
}
if (args.Contains("--msi-rights-binding", StringComparer.Ordinal))
{
    MsiRightsBindingTests.Run();
    return;
}

// Pure component fixtures: no SCM, installed service, real policy or network.
const string Organization="fixture-org";
string trust=new('a',64),profile=new('b',64);
string PathFor(string name)=>Path.GetFullPath(Path.Combine(Path.GetTempPath(),"kvp-transition-fixture",name));
var policy=new Dictionary<string,string>(StringComparer.Ordinal){
    ["document"]=PathFor("policy"),["signature"]=PathFor("signature"),["publicKey"]=PathFor("public"),
    ["history"]=PathFor("history"),["trustAnchor"]=PathFor("anchor"),["checkpoint"]=PathFor("checkpoint"),
    ["trustAnchorSha256"]=trust,["profileSha256"]=profile};
byte[] old=JsonSerializer.SerializeToUtf8Bytes(new{
    mode="COMMERCIAL",policy_organization=Organization,policy_document="old-document",policy_signature="old-signature",
    policy_public_key="old-public",policy_state="fixture-preserve-state",listeners_file="fixture-preserve-listeners",
    authentication=new{type="certificate"},client_pki=new{ca_der="fixture-ca",base_crl_der="fixture-crl"},
    production_authority=new{history="old-history",trust_anchor="old-anchor",checkpoint="old-checkpoint",trust_anchor_sha256=trust,profile_sha256=profile}});
byte[] original=old.ToArray();
int checks=0;
void Check(bool condition,string message){checks++;if(!condition)throw new Exception(message);}
void Deny(byte[] config,string org,IReadOnlyDictionary<string,string> selection,string message){
    checks++;try{_=CommercialPolicyAuthoringApi.BuildPolicyTransitionCandidate(config,org,selection);}
    catch(InvalidDataException){return;}
    throw new Exception(message);
}

byte[] candidate=CommercialPolicyAuthoringApi.BuildPolicyTransitionCandidate(old,Organization,policy);
using(var parsed=JsonDocument.Parse(candidate)){
    var root=parsed.RootElement;var authority=root.GetProperty("production_authority");
    Check(root.GetProperty("policy_document").GetString()==policy["document"]&&root.GetProperty("policy_signature").GetString()==policy["signature"]&&root.GetProperty("policy_public_key").GetString()==policy["publicKey"],"policy paths not updated");
    Check(authority.GetProperty("history").GetString()==policy["history"]&&authority.GetProperty("trust_anchor").GetString()==policy["trustAnchor"]&&authority.GetProperty("checkpoint").GetString()==policy["checkpoint"],"authority paths not updated");
    Check(authority.GetProperty("trust_anchor_sha256").GetString()==trust&&authority.GetProperty("profile_sha256").GetString()==profile,"deployment pins changed");
    Check(root.GetProperty("policy_state").GetString()=="fixture-preserve-state"&&root.GetProperty("listeners_file").GetString()=="fixture-preserve-listeners"&&root.GetProperty("authentication").GetProperty("type").GetString()=="certificate","unrelated configuration changed");
}
byte[] directory=CommercialPolicyAuthoringApi.BuildDirectoryAuthenticationCandidate(candidate,
    @"\\.\pipe\fixture-broker",PathFor("broker.token"),PathFor("management.exe"),new string('e',64));
using(var fixture=JsonDocument.Parse(directory))
using(var before=JsonDocument.Parse(candidate)){
    var next=fixture.RootElement;
    var auth=next.GetProperty("authentication");
    Check(auth.GetProperty("type").GetString()=="directory_broker"&&auth.GetProperty("token_file").GetString()==PathFor("broker.token"),"broker binding missing");
    Check(!next.TryGetProperty("client_pki",out _),"AD migration still requires a client certificate");
    foreach(var field in before.RootElement.EnumerateObject().Where(p=>p.Name is not ("authentication" or "client_pki")))
        Check(next.GetProperty(field.Name).GetRawText()==field.Value.GetRawText(),"migration changed signed-policy or runtime field "+field.Name);
}
try{
    _=CommercialPolicyAuthoringApi.BuildDirectoryAuthenticationCandidate(directory,@"\\.\pipe\fixture",PathFor("token"),PathFor("exe"),new string('e',64));
    throw new Exception("repeated directory migration accepted");
}catch(InvalidDataException){checks++;}
Check(old.AsSpan().SequenceEqual(original),"input buffer mutated");
Deny(old,"other-org",policy,"wrong organization accepted");
Deny(old,Organization,new Dictionary<string,string>(policy){["profileSha256"]=new string('c',64)},"implicit profile rebind accepted");
Deny(old,Organization,new Dictionary<string,string>(policy){["trustAnchorSha256"]=new string('d',64)},"implicit trust rotation accepted");
var indexedConfiguration=System.Text.Json.Nodes.JsonNode.Parse(old)!.AsObject();
indexedConfiguration["production_authority"]!.AsObject()["publication_directory"]=PathFor("indexed");
Deny(JsonSerializer.SerializeToUtf8Bytes(indexedConfiguration),Organization,policy,
    "legacy restart transition replaced the indexed checkpoint configuration");
Deny(old,Organization,new Dictionary<string,string>(policy){["history"]="relative"},"relative path accepted");
Deny(old,Organization,new Dictionary<string,string>(policy){["unexpected"]="fixture"},"extra field accepted");
var missing=new Dictionary<string,string>(policy);missing.Remove("checkpoint");Deny(old,Organization,missing,"missing checkpoint accepted");
string duplicate="{\"mode\":\"COMMERCIAL\",\"mode\":\"COMMERCIAL\",\"policy_organization\":\"fixture-org\"}";
Deny(Encoding.UTF8.GetBytes(duplicate),Organization,policy,"duplicate JSON member accepted");
ProfileFallbackTests.Run();
var routedProfile=new CommercialPolicyAuthoringApi.ProfileInput("fixture",Organization,"hub","fixture",
    "021122334455","021122334466","10.7.0.2","10.7.0.1",1,61,1,"TAP","192.0.2.2","192.0.2.10",18443,
    "vpn.example.test",null,null,null,true,"DirectoryPassword");
CommercialPolicyAuthoringApi.ValidateProfileAddressing(routedProfile);
var tapProfile=routedProfile with {EthernetDhcp=true,PeerMac="",LocalIp="",PeerIp=""};
CommercialPolicyAuthoringApi.ValidateProfileAddressing(tapProfile);
checks+=2;
foreach(var invalid in new[]{tapProfile with {PeerIp="10.7.0.1"},tapProfile with {EthernetDhcp=false}})
{
    try { CommercialPolicyAuthoringApi.ValidateProfileAddressing(invalid); throw new Exception("invalid address mode accepted"); }
    catch(InvalidDataException){ checks++; }
}
var newDir=PathFor("prepared");
var oldDir=PathFor("active");
string newOrg="production-fixture";
string[] Runtime(string directory)=>new[]{"policy.state","policy-journal.key","listeners.json","read.token","control.token","administration.journal"}
    .Select(name=>Path.Combine(directory,name)).ToArray();
byte[] RebindFixture(string org,string authentication,string directory,int port,string anchor,string profileHash,string[]? peers=null,
    string? statePath=null,string? policyPath=null)
{
    var files=Runtime(directory);
    return JsonSerializer.SerializeToUtf8Bytes(new {
        mode="COMMERCIAL",policy_organization=org,bind_ip="192.0.2.10",port,allowed_peers=peers??["192.0.2.20"],
        policy_document=policyPath??policy["document"],policy_signature=policy["signature"],policy_public_key=policy["publicKey"],
        production_authority=new { history=policy["history"],trust_anchor=policy["trustAnchor"],checkpoint=policy["checkpoint"],
            trust_anchor_sha256=anchor,profile_sha256=profileHash },
        policy_state=statePath??files[0],policy_journal_key=files[1],listeners_file=files[2],identity_directory=(string?)null,
        administration=new {port=19443,read_token_file=files[3],control_token_file=files[4],journal_file=files[5]},
        authentication=new {type=authentication}
    });
}
var previous=RebindFixture(Organization,"certificate",oldDir,18443,new string('c',64),new string('d',64));
var proposed=RebindFixture(newOrg,"directory_broker",newDir,18443,trust,profile,peers:["192.0.2.25"]);
CommercialPolicyAuthoringApi.ValidatePreparedDirectoryRebind(previous,proposed,newOrg,newDir,policy);
checks++;
foreach(var invalid in new[]{
    RebindFixture(newOrg,"directory_broker",newDir,18444,trust,profile),
    RebindFixture(newOrg,"directory_broker",newDir,18443,trust,profile,peers:[]),
    RebindFixture(newOrg,"directory_broker",newDir,18443,trust,profile,peers:["0.0.0.0"]),
    RebindFixture(newOrg,"directory_broker",newDir,18443,trust,profile,statePath:Runtime(oldDir)[0]),
    RebindFixture(newOrg,"directory_broker",newDir,18443,trust,profile,policyPath:PathFor("unverified-policy")),
    RebindFixture(Organization,"directory_broker",newDir,18443,trust,profile)})
{
    try { CommercialPolicyAuthoringApi.ValidatePreparedDirectoryRebind(previous,invalid,newOrg,newDir,policy); throw new Exception("unsafe rebind accepted"); }
    catch(InvalidDataException){ checks++; }
}
var expiredPolicy=new CommercialPolicyAuthoringApi.Policy(2,false,Organization,4,100,200,8,8,[],[],[new string('a',64)],null,[],
    EthernetSegments:[new("fixture-hub",7,new(9,"fixture-interface"))],
    IpsecTunnels:[new("fixture-tunnel", new string('b', 64))],LocalAccountFreshness:[new("unbound-hub",5)]);
var webJson=new JsonSerializerOptions(JsonSerializerDefaults.Web);
var snakeJson=new JsonSerializerOptions { PropertyNamingPolicy=JsonNamingPolicy.SnakeCaseLower };
foreach(var options in new[]{webJson,snakeJson})
{
    string field=options==webJson?"localAccountFreshness":"local_account_freshness";
    string hub=options==webJson?"hubId":"hub_id";
    string seconds=options==webJson?"maxStaleSeconds":"max_stale_seconds";
    using var doc=JsonDocument.Parse(JsonSerializer.Serialize(expiredPolicy,options));
    var entry=doc.RootElement.GetProperty(field)[0];
    if(entry.GetProperty(hub).GetString()!="unbound-hub"||entry.GetProperty(seconds).GetUInt16()!=5)throw new Exception("freshness DTO wire mismatch");
    var roundtrip=JsonSerializer.Deserialize<CommercialPolicyAuthoringApi.Policy>(doc.RootElement.GetRawText(),options)!;
    if(roundtrip.LocalAccountFreshness is not [{ HubId:"unbound-hub", MaxStaleSeconds:5 }])throw new Exception("freshness DTO roundtrip failed");
    using var legacy=JsonDocument.Parse(JsonSerializer.Serialize(expiredPolicy with { LocalAccountFreshness=null },options));
    if(legacy.RootElement.TryGetProperty(field,out _))throw new Exception("absent freshness emitted");
    checks++;
}
var recoveredPolicy=expiredPolicy with { Revision=5,IssuedAt=200,ExpiresAt=400 };
CommercialPolicyAuthoringApi.ValidateExpiredRecoveryPolicy(expiredPolicy,recoveredPolicy);checks++;
foreach(var invalid in new[]{recoveredPolicy with { Revision=6 },recoveredPolicy with { IssuedAt=199 },
    recoveredPolicy with { RevokedSubjects=[] },recoveredPolicy with { EthernetSegments=[] },
    recoveredPolicy with { IpsecTunnels=[] },recoveredPolicy with { MaxSessions=9 },
    recoveredPolicy with { LocalAccountFreshness=null },recoveredPolicy with { LocalAccountFreshness=[] },
    recoveredPolicy with { LocalAccountFreshness=[new("unbound-hub",6)] },recoveredPolicy with { LocalAccountFreshness=[new("another-hub",5)] }})
{
    try { CommercialPolicyAuthoringApi.ValidateExpiredRecoveryPolicy(expiredPolicy,invalid); throw new Exception("unsafe expired recovery accepted"); }
    catch(InvalidDataException){ checks++; }
}
var legacyExpired=expiredPolicy with { LocalAccountFreshness=null };
CommercialPolicyAuthoringApi.ValidateExpiredRecoveryPolicy(legacyExpired,legacyExpired with { Revision=5,IssuedAt=200,ExpiresAt=400 });checks++;
try { CommercialPolicyAuthoringApi.ValidateExpiredRecoveryPolicy(legacyExpired,recoveredPolicy);throw new Exception("freshness added during recovery"); }
catch(InvalidDataException){ checks++; }
Console.WriteLine($"{checks} pure transition and recovery checks passed; no SCM or service operation.");
await SiteToSiteApiTests.Run();
WindowsLocalIpsecTests.Run();
