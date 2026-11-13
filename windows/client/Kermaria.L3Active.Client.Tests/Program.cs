using Kermaria.L3Active.Client;
using System.Text.Json;
static void Check(bool ok) { if (!ok) throw new Exception("Test échoué"); }
static void Reject(Action action) { try { action(); } catch (InvalidDataException) { return; } throw new Exception("Refus attendu"); }
string nonce = new('A', 64);
using (var req = JsonDocument.Parse(ActiveProtocol.Request("Connect", nonce, "site-1"))) { Check(req.RootElement.GetProperty("ProfileId").GetString() == "site-1"); Check(req.RootElement.EnumerateObject().Count() == 4); }
using (var req = JsonDocument.Parse(ActiveProtocol.Request("Status", nonce, "ignored"))) Check(req.RootElement.EnumerateObject().Count() == 3);
Reject(() => ActiveProtocol.Request("Connect", nonce, "../profil"));
var profiles = ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"accepted","Profiles":[{"Id":"site-1","DisplayName":"Site 1"}]}""", "ListProfiles");
Check(profiles.Profiles![0].Id == "site-1");
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"LAB_ONLY","State":"Connected","Result":"accepted"}""", "Status"));
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"accepted","Profiles":[{"Id":"x","DisplayName":"X"},{"Id":"x","DisplayName":"Y"}]}""", "ListProfiles"));
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"accepted"}""", "ListProfiles"));
Check(ActiveProtocol.StateLabel("Connecting") != "Connecté" && ActiveProtocol.StateLabel("Faulted") != "Connecté" && ActiveProtocol.StateLabel("Connected") == "Connecté");
Reject(() => ActiveProtocol.StateLabel("Unknown"));
Console.WriteLine("PASS : contrat JSON, profils, états et refus");
var health=new Kermaria.ServiceProtocol.ClientServicesHealth(DateTimeOffset.UtcNow,Kermaria.ServiceProtocol.ServiceNames.All.Select(n=>new Kermaria.ServiceProtocol.ServiceHealth(n,"Running",true,"fixture")).ToArray(),"Idle","NotMeasured");
var info=new ClientInfo("0.6.0","fixture","unconfigured",null,null,"Stopped",[],[],ServicesHealth:health);
var idle=ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:info)),"ClientInfo");
Check(idle.State=="Idle"&&idle.Info!.ServicesHealth!.DataPlaneState=="NotMeasured");
Reject(()=>ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:info with{ServicesHealth=health with{TunnelState="Connected"}})),"ClientInfo"));
Reject(()=>ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:info with{ServicesHealth=health with{Services=health.Services[..4]}})),"ClientInfo"));
Console.WriteLine("PASS : cinq services Running ne deviennent pas Connected ; santé distincte et cohérente avec le tunnel (fixtures).");

var catalog = Kermaria.ServiceProtocol.VpnProtocols.Catalog();
Check(catalog.Select(p => p.Id).SequenceEqual(new[] { "kermaria", "ikev2", "l2tp_ipsec", "wireguard" }));
foreach (var protocol in catalog)
{
    using var request = JsonDocument.Parse(ActiveProtocol.Request("Connect", nonce, "lab-profile", protocol.Id));
    Check(request.RootElement.GetProperty("Protocol").GetString() == protocol.Id);
    Reject(() => ActiveProtocol.Request("Status", nonce, null, protocol.Id));
    var configured = info with { Profiles = [new ClientProfile("lab-profile", "LAB_ONLY", "vpn.example", "lab", null, [], Protocol: protocol.Id)], Protocols = catalog };
    var parsed = ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:configured)),"ClientInfo");
    Check(parsed.Info!.Profiles[0].Protocol == protocol.Id);
    Check(ActiveProtocol.CanConnect(parsed.Info, "lab-profile", protocol.Id) == true);
    Check(!ActiveProtocol.CanConnect(parsed.Info, "missing-profile", protocol.Id));
    foreach (var other in catalog.Where(p => p.Id != protocol.Id)) Check(!ActiveProtocol.CanConnect(parsed.Info, "lab-profile", other.Id));
}
Reject(() => ActiveProtocol.Request("Connect", nonce, "lab-profile", "l2tp"));
var nativeCatalog = info with { Protocols = catalog };
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:nativeCatalog with {Protocols=[catalog[0],catalog[1],catalog[1],catalog[3]]})),"ClientInfo"));
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:nativeCatalog with {Protocols=[catalog[0],catalog[1] with { State="unsupported" },catalog[2],catalog[3]]})),"ClientInfo"));
foreach (string decision in new[] { "invalid_protocol", "protocol_mismatch", "unsupported_protocol" })
{
    var refused = ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle",decision,null)),"Connect");
    Check(refused.State != "Connected" && ActiveProtocol.ResultLabel(decision).Length > 10);
}
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Connected","accepted",null,Transport:"pptp")),"Status"));
Console.WriteLine("PASS : sélection explicite des quatre protocoles, filtrage par profil, refus des capacités fictives et messages français (fixtures, sans réseau).");

var enrollmentBundle = new Kermaria.ManagedAdapters.ManagedEnrollmentBundle("kermaria-managed-enrollment-v1", "LAB_ONLY",
    new("org-lab", "client", Guid.NewGuid()), "wss://127.0.0.1:5089" + Kermaria.ManagedAdapters.ManagementChannel.Path,
    new string('A',64),new string('B',64),DateTimeOffset.UtcNow.AddHours(1));
using(var enrollmentRequest=JsonDocument.Parse(ActiveProtocol.Request("EnrollManagedMachine",nonce,null,enrollment:enrollmentBundle)))
    Check(enrollmentRequest.RootElement.GetProperty("Enrollment").GetProperty("Scope").GetProperty("MachineId").GetString()=="client");
Reject(()=>ActiveProtocol.Request("Status",nonce,null,enrollment:enrollmentBundle));
Reject(()=>ActiveProtocol.Request("EnrollManagedMachine",nonce,"unexpected",enrollment:enrollmentBundle));
Reject(()=>ActiveProtocol.Request("EnrollManagedMachine",nonce,null,enrollment:enrollmentBundle with{ExpiresAt=DateTimeOffset.UtcNow.AddMinutes(-1)}));
Check(ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","already_configured",null)),"EnrollManagedMachine").Result=="already_configured");
Reject(()=>ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","already_configured",null)),"Connect"));
Console.WriteLine("PASS : fichier d’enrôlement public borné, opération dédiée, expiration et état déjà configuré distinct (contrats).");
