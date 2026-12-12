using Kermaria.L3Active.Client;
using System.Text.Json;
System.Globalization.CultureInfo.CurrentUICulture = System.Globalization.CultureInfo.GetCultureInfo("fr-FR");
ConnectionSelectionTests.Run();
static void Check(bool ok) { if (!ok) throw new Exception("Test échoué"); }
static void Reject(Action action) { try { action(); } catch (InvalidDataException) { return; } throw new Exception("Refus attendu"); }
string nonce = new('A', 64);
// The GUI first asks for a legacy review. The agent can require explicit
// signing-key review before returning the profile or accepting confirmation.
string ImportRefusal(string error) => JsonSerializer.Serialize(
    new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_refused", null, ImportError: error));
foreach (var (error, operation, otherOperation) in new[]
{
    ("password_grant_review_required", "ReviewCommercialProfile", "ImportCommercialProfile"),
    ("password_grant_key_not_confirmed", "ImportCommercialProfile", "ReviewCommercialProfile")
})
{
    var message = ImportRefusal(error);
    Check(ActiveProtocol.Parse(message, operation).ImportError == error);
    Reject(() => ActiveProtocol.Parse(message, otherOperation));
    Reject(() => ActiveProtocol.Parse(message, "Status"));
}
Reject(() => ActiveProtocol.Parse(ImportRefusal("unknown_grant_error"), "ReviewCommercialProfile"));
var grantReview = new Kermaria.ServiceProtocol.CommercialProfileImportReview(nonce, DateTimeOffset.UtcNow.AddMinutes(1),
    "fixture", "Private fixture", "gateway.example.test", "org", "hub", "DirectoryPassword", false,
    "Fixture CA", nonce, nonce, nonce, "http://ca.example.test/fixture.crl", PasswordGrantKeySha256: new string('B', 64));
string Reviewed(Kermaria.ServiceProtocol.CommercialProfileImportReview value) => JsonSerializer.Serialize(
    new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_reviewed", null, ImportReview: value));
Check(ActiveProtocol.Parse(Reviewed(grantReview), "ReviewCommercialProfile").ImportReview == grantReview);
Reject(() => ActiveProtocol.Parse(Reviewed(grantReview with { PasswordGrantKeySha256 = "truncated" }), "ReviewCommercialProfile"));
Reject(() => ActiveProtocol.Parse(Reviewed(grantReview with { Authentication = "CommercialCertificate" }), "ReviewCommercialProfile"));
Reject(() => ActiveProtocol.Parse(Reviewed(grantReview with { EthernetDhcp = true }), "ReviewCommercialProfile"));
Console.WriteLine("PASS L3 key review and confirmation refusals stay bound to the right IPC operation.");
using (var req = JsonDocument.Parse(ActiveProtocol.Request("Connect", nonce, "site-1"))) { Check(req.RootElement.GetProperty("ProfileId").GetString() == "site-1"); Check(req.RootElement.EnumerateObject().Count() == 4); }
using (var req = JsonDocument.Parse(ActiveProtocol.Request("Status", nonce, "ignored"))) Check(req.RootElement.EnumerateObject().Count() == 3);
Reject(() => ActiveProtocol.Request("Connect", nonce, "../profil"));
var profiles = ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"accepted","Profiles":[{"Id":"site-1","DisplayName":"Site 1"}]}""", "ListProfiles");
Check(profiles.Profiles![0].Id == "site-1");
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"LAB_ONLY","State":"Connected","Result":"accepted"}""", "Status"));
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"accepted","Profiles":[{"Id":"x","DisplayName":"X"},{"Id":"x","DisplayName":"Y"}]}""", "ListProfiles"));
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"accepted"}""", "ListProfiles"));
Check(ActiveProtocol.StateLabel("Connecting") != "Connecté" && ActiveProtocol.StateLabel("Faulted") != "Connecté" && ActiveProtocol.StateLabel("Connected") == "Connecté");
Check(ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"accepted","ConnectedAt":"2026-12-02T10:00:00Z"}""", "Status").ConnectedAt is not null);
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"accepted","ConnectedAt":"2026-12-02T10:00:00Z"}""", "Status"));
var unavailable = ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"policy_unavailable"}""", "ClientInfo");
Check(unavailable.Info is null && unavailable.State == "Connected");
Check(ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"policy_disconnect_denied"}""", "Disconnect").Result == "policy_disconnect_denied");
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Connected","Result":"policy_disconnect_denied"}""", "ClientInfo"));
Check(ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Faulted","Result":"accepted","Info":{"EnrollmentState":"unconfigured","UpdaterState":"Stopped","Profiles":[],"AuthenticationMethods":[],"DetailedState":"Reconnecting"}}""", "ClientInfo").Info?.DetailedState == "Reconnecting");
Reject(() => ActiveProtocol.Parse("""{"Version":1,"Mode":"ACTIVE_CANDIDATE","State":"Idle","Result":"accepted","Info":{"EnrollmentState":"unconfigured","UpdaterState":"Stopped","Profiles":[],"AuthenticationMethods":[],"DetailedState":"Reconnecting"}}""", "ClientInfo"));
Reject(() => ActiveProtocol.StateLabel("Unknown"));
Console.WriteLine("PASS : contrat JSON, profils, états et refus");
var health=new Kermaria.ServiceProtocol.ClientServicesHealth(DateTimeOffset.UtcNow,Kermaria.ServiceProtocol.ServiceNames.All.Select(n=>new Kermaria.ServiceProtocol.ServiceHealth(n,"Running",true,"fixture")).ToArray(),"Idle","NotMeasured");
var info=new ClientInfo("0.6.0","fixture","unconfigured",null,null,"Stopped",[],[],ServicesHealth:health);
var idle=ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:info)),"ClientInfo");
var startupCalls = new List<string>();
var startup = await StartupRefresh.Read(
    () => { startupCalls.Add("ClientInfo"); return Task.FromResult(idle); },
    () => { startupCalls.Add("Heartbeat"); return Task.CompletedTask; }, true, e => e is IOException);
Check(startupCalls.SequenceEqual(new[] { "ClientInfo", "Heartbeat" }));
Check(startup.Info!.EnrollmentState == "unconfigured" && HubSelection.Hubs(startup.Info).Length == 0);
Check(!HubSelection.CanConnect(startup.Info, "", "", Kermaria.ServiceProtocol.VpnProtocols.Kermaria));
startupCalls.Clear();
await StartupRefresh.Read(() => { startupCalls.Add("ClientInfo"); return Task.FromResult(idle); },
    () => { startupCalls.Add("Heartbeat"); return Task.CompletedTask; }, false, e => e is IOException);
Check(startupCalls.SequenceEqual(new[] { "ClientInfo" }));
var afterFailedHeartbeat = await StartupRefresh.Read(() => Task.FromResult(idle),
    () => Task.FromException(new IOException("simulated")), true, e => e is IOException);
Check(afterFailedHeartbeat == idle);
Console.WriteLine("PASS : démarrage simulé vierge, lecture ClientInfo et heartbeat seuls, aucune connexion demandée.");
Check(idle.State=="Idle"&&idle.Info!.ServicesHealth!.DataPlaneState=="NotMeasured");
Reject(()=>ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:info with{ServicesHealth=health with{TunnelState="Connected"}})),"ClientInfo"));
Reject(()=>ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:info with{ServicesHealth=health with{Services=health.Services[..4]}})),"ClientInfo"));
Console.WriteLine("PASS : cinq services Running ne deviennent pas Connected ; santé distincte et cohérente avec le tunnel (fixtures).");

var catalog = Kermaria.ServiceProtocol.VpnProtocols.Catalog();
string[] expectedProtocols = ["kermaria", "ikev2", "l2tp_ipsec", "wireguard"];
string communityStatus = JsonSerializer.Serialize(new Response(1, "ACTIVE_CANDIDATE", "Connected",
    "accepted", null, Transport: "openvpn"));
#if KVP_OPENVPN_CANDIDATE
expectedProtocols = [.. expectedProtocols, "openvpn"];
var openVpnProfile = new ClientProfile("fixture-openvpn", "Community", "vpn.example", "lab", null, [],
    Authentication: "Kerberos", Protocol: "openvpn", Hub: "fixture");
var emptyCandidate = info with { Protocols = catalog };
Check(ConnectionSelection.Choices(emptyCandidate).Length == 0);
var configuredCandidate = emptyCandidate with { Profiles = [openVpnProfile] };
Check(ConnectionSelection.Choices(configuredCandidate).Single().Profile == openVpnProfile);
Check(!ConnectionSelection.CanChooseLayer(openVpnProfile));
Check(ConnectionSelection.CanStart(openVpnProfile));
Check(HubSelection.CanConnect(configuredCandidate, "lab/fixture", "fixture-openvpn", "openvpn"));
Check(ActiveProtocol.Parse(communityStatus, "Status").Transport == "openvpn");
#else
Reject(() => ActiveProtocol.Request("Connect", nonce, "fixture-openvpn", "openvpn"));
Reject(() => ActiveProtocol.Parse(communityStatus, "Status"));
#endif
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1, "ACTIVE_CANDIDATE", "Connecting",
    "accepted", null, Transport: "openvpn")), "Status"));
Check(catalog.Select(p => p.Id).SequenceEqual(expectedProtocols));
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
// Un etat, un libelle ou une description qui s'ecarte du catalogue partage est
// refuse ; le catalogue intact est accepte, y compris pour les protocoles
// natifs passes a "implemented".
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:nativeCatalog with {Protocols=[catalog[0],catalog[1] with { State="native_lab" },catalog[2],catalog[3]]})),"ClientInfo"));
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:nativeCatalog with {Protocols=[catalog[0],catalog[1] with { Label="IKEv2 " },catalog[2],catalog[3]]})),"ClientInfo"));
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:nativeCatalog with {Protocols=[catalog[0],catalog[1] with { Detail="" },catalog[2],catalog[3]]})),"ClientInfo"));
Check(ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle","accepted",null,Info:nativeCatalog)),"ClientInfo").Info!.Protocols!.SequenceEqual(catalog));
foreach (string decision in new[] { "invalid_protocol", "protocol_mismatch", "unsupported_protocol" })
{
    var refused = ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Idle",decision,null)),"Connect");
    Check(refused.State != "Connected" && ActiveProtocol.ResultLabel(decision).Length > 10);
}
Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(new Response(1,"ACTIVE_CANDIDATE","Connected","accepted",null,Transport:"pptp")),"Status"));
Console.WriteLine("PASS : sélection explicite des protocoles compilés, filtrage par profil, refus des capacités fictives et messages français (fixtures, sans réseau).");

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

// All hubs share the SAME global protocol catalog. No hub-specific protocol
// list exists. A connection chooses ONE protocol and requires its access
// profile, which is distinct from the hub capabilities.
var hubInfo = info with { Protocols = catalog, Profiles =
[
    new ClientProfile("q", "QUIC hub A", "vpn.lab", "org", null, [], Protocol: Kermaria.ServiceProtocol.VpnProtocols.Kermaria, Hub: "shared"),
    new ClientProfile("w", "WireGuard hub A", "vpn.lab", "org", null, [], Protocol: Kermaria.ServiceProtocol.VpnProtocols.WireGuard, Hub: "shared"),
    new ClientProfile("i", "IKEv2 hub B", "vpn.lab", "org", null, [], Protocol: Kermaria.ServiceProtocol.VpnProtocols.Ikev2, Hub: "other"),
    new ClientProfile("foreign", "Foreign hub A", "vpn.lab", "another", null, [], Protocol: Kermaria.ServiceProtocol.VpnProtocols.Ikev2, Hub: "shared"),
    new ClientProfile("unknown", "No hub", "vpn.lab", "org", null, [], Protocol: Kermaria.ServiceProtocol.VpnProtocols.Kermaria)
] };
var hubs = HubSelection.Hubs(hubInfo);
Check(hubs.Length == 3);
Check(HubSelection.Profiles(hubInfo, "org/shared").Length == 2);
var globalProtocolIds = HubSelection.Protocols(hubInfo).Select(protocol => protocol.Id).ToArray();
Check(globalProtocolIds.SequenceEqual(catalog.Select(protocol => protocol.Id)));
// Removing or switching a hub never removes a globally supported protocol.
Check(HubSelection.Protocols(hubInfo with { Profiles = [hubInfo.Profiles[2]] })
    .Select(protocol => protocol.Id).SequenceEqual(globalProtocolIds));
Check(HubSelection.Protocols(hubInfo with { Profiles = [] })
    .Select(protocol => protocol.Id).SequenceEqual(globalProtocolIds));
Check(HubSelection.Protocols(info).Length == 0); // No advertised capabilities, no invented ones.
Check(HubSelection.CanConnect(hubInfo, "org/shared", "q", Kermaria.ServiceProtocol.VpnProtocols.Kermaria));
Check(HubSelection.CanConnect(hubInfo, "org/shared", "w", Kermaria.ServiceProtocol.VpnProtocols.WireGuard));
Check(!HubSelection.CanConnect(hubInfo, "org/shared", "q", Kermaria.ServiceProtocol.VpnProtocols.WireGuard));
Check(!HubSelection.CanConnect(hubInfo, "org/shared", "i", Kermaria.ServiceProtocol.VpnProtocols.Ikev2));
Check(!HubSelection.CanConnect(hubInfo, "org/shared", "foreign", Kermaria.ServiceProtocol.VpnProtocols.Ikev2));
Check(!HubSelection.CanConnect(hubInfo, "org/shared", "unknown", Kermaria.ServiceProtocol.VpnProtocols.Kermaria));
Check(HubSelection.Hubs(info).Length == 0);
using (var request = JsonDocument.Parse(ActiveProtocol.Request("Connect", nonce, "q", Kermaria.ServiceProtocol.VpnProtocols.Kermaria)))
{
    Check(request.RootElement.GetProperty("Protocol").ValueKind == JsonValueKind.String);
    Check(request.RootElement.GetProperty("Protocol").GetString() == Kermaria.ServiceProtocol.VpnProtocols.Kermaria);
}
Reject(() => ActiveProtocol.Request("Connect", nonce, "q", "kermaria,wireguard"));
Check(ActiveProtocol.ResultLabel("conflict").Contains("autorisation", StringComparison.OrdinalIgnoreCase));
Console.WriteLine("PASS : protocoles globaux sur tous les hubs, un seul par connexion, droits de profil et isolation organisation.");
var now = DateTimeOffset.UtcNow;
var configuredDevice = info with {
    DeviceName = "KVP-SPEED8-CLI", EnrollmentState = "configured",
    Profiles = [new ClientProfile("p", "Speed8", "vpn.lab", "org-lab", null, [],
        Protocol: Kermaria.ServiceProtocol.VpnProtocols.Kermaria, Hub: "speed8-l3")]
};
var adapterRequest = AdapterRequestFile.Create(configuredDevice, "available", "l3", "Carte L3 RC1", now);
Check(adapterRequest.Attestation == "untrusted_request_only" && adapterRequest.Kind == "l3");
var serializedRequest = AdapterRequestFile.Serialize(adapterRequest, now);
var parsedAdapterRequest = AdapterRequestFile.Parse(serializedRequest, now);
Check(parsedAdapterRequest.RequestId == adapterRequest.RequestId &&
    parsedAdapterRequest.MachineId == "KVP-SPEED8-CLI");
Reject(() => AdapterRequestFile.Create(configuredDevice, "available", "pptp", "Carte test", now));
Reject(() => AdapterRequestFile.Create(configuredDevice, "available", "l3", "../bad", now));
Reject(() => AdapterRequestFile.Parse(serializedRequest, now.AddHours(2)));
Reject(() => AdapterRequestFile.Parse(serializedRequest.Replace("untrusted_request_only", "signed_approval"), now));
bool refusedUnenrolled = false;
try { AdapterRequestFile.Create(configuredDevice with { EnrollmentState = "unconfigured" }, "available", "l3", "Carte test", now); }
catch (UnauthorizedAccessException) { refusedUnenrolled = true; }
Check(refusedUnenrolled);
bool refusedOffline = false;
try { AdapterRequestFile.Create(configuredDevice, "awaiting_configuration", "l3", "Carte test", now); }
catch (UnauthorizedAccessException) { refusedOffline = true; }
Check(refusedOffline);
Console.WriteLine("PASS : demande WPF declarative, format borne, identite locale, droits non implicites, invalidation et expiration.");
