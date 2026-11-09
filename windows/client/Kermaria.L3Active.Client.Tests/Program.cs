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
