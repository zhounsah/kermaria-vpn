using System.Text.Json;
using System.Security.AccessControl;
using Kermaria.Configuration;
int checks=0;
void Check(bool result){checks++;if(!result)throw new Exception("Commercial empty/configuration invariant failed");}
void Reject(Action action){try{action();}catch(Exception e)when(e is InvalidDataException or InvalidOperationException or JsonException or IOException){checks++;return;}throw new Exception("Invalid administrative change accepted");}
string root=Path.GetFullPath(args[0]);Directory.CreateDirectory(root);
var store=new ConfigurationStore(Path.Combine(root,Guid.NewGuid().ToString("N")));
var empty=store.Read();ProductConfiguration.Validate(empty);
Check(empty.Revision==0&&!empty.DataConfigured&&empty.Organizations.Length==0&&empty.Hubs.Length==0&&empty.AddressPools.Length==0&&empty.Transports.Length==0&&empty.Modules.Length==0&&empty.PkiProviders.Length==0&&empty.TrustAnchors.Length==0);
// Independent configuration fixtures only; no host/network/module is changed.
var owned=empty with{Organizations=[new("customer","Customer")],Hubs=[new("branch","customer","L3")]};
var first=store.Commit(owned,0,"fixture-admin","explicit fixture configuration");Check(first.Revision==1);
Reject(()=>store.Commit(owned,0,"fixture-admin","stale CAS"));
var second=store.Commit(owned with{Routes=[new("192.0.2.0/24",null)]},1,"fixture-admin","explicit route proposal");Check(second.Revision==2);
var rollback=store.Rollback(1,2,"fixture-admin","restore prior configuration as a new revision");Check(rollback.Revision==3&&rollback.Routes.Length==0);
Check(new ConfigurationStore(Path.Combine(root,Directory.GetDirectories(root).Select(Path.GetFileName).Last()!)).Read().Revision==3);
Reject(()=>ProductConfiguration.Validate(owned with{Hubs=[new("orphan","missing","L2")]}));
Reject(()=>ProductConfiguration.Validate(owned with{Routes=[new("invalid",null)]}));
Reject(()=>ConfigurationStore.Parse("{\"schemaVersion\":1,\"schemaVersion\":1}"u8.ToArray()));
Reject(()=>store.Commit(owned,3,"","missing actor"));
var settings=JsonSerializer.SerializeToElement(new { });
Reject(()=>ProductConfiguration.Validate(owned with{Modules=[new("a","1",["b"],true,settings),new("b","1",["a"],true,settings)]}));
var withTrust=store.Commit(owned with{TrustAnchors=[new("owner","data-policy","ed25519-public-key",new string('a',64))]},3,"fixture-admin","initial explicit trust provisioning");
Reject(()=>store.Rollback(0,withTrust.Revision,"fixture-admin","must not rewind trust or journals"));
var additional=store.Commit(withTrust with{TrustAnchors=[..withTrust.TrustAnchors,new("publisher","module-code","x509-certificate",new string('b',64))]},withTrust.Revision,"fixture-admin","explicit additive trust provisioning");Check(additional.TrustAnchors.Length==2);
Reject(()=>store.Commit(additional with{TrustAnchors=[new("owner","data-policy","ed25519-public-key",new string('c',64))]},additional.Revision,"fixture-admin","must not rotate an existing authority silently"));
if(OperatingSystem.IsWindows())
{
 string unsafeDirectory=Path.Combine(root,"untrusted-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(unsafeDirectory);
 var acl=new DirectoryInfo(unsafeDirectory).GetAccessControl();acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.WorldSid,null),System.Security.AccessControl.FileSystemRights.Write,System.Security.AccessControl.AccessControlType.Allow));new DirectoryInfo(unsafeDirectory).SetAccessControl(acl);
 Reject(()=>new ConfigurationStore(unsafeDirectory));
}
var registry=new ModuleRegistry();registry.Register(new FixtureModule("policy",false));registry.Register(new FixtureModule("data",true));
var config=empty with{Modules=[new("policy","1",[],true,settings),new("data","1",["policy"],true,settings)]};
try{await registry.ActivateAsync(config,"data",default);throw new Exception("Disabled dependency accepted");}catch(InvalidDataException){checks++;}
await registry.ActivateAsync(config,"policy",default);Check(registry.State("policy")=="Running");
try{await registry.ActivateAsync(config,"data",default);throw new Exception("Data started without a genuine admission provider");}catch(InvalidDataException){checks++;}
Check(registry.State("data")=="Stopped");await registry.DeactivateAsync(config,"policy",default);Check(registry.State("policy")=="Stopped");
Console.WriteLine($"PASS {checks} empty install/configuration/CAS/rollback/module/default-deny fixture assertions; no real network or policy grant");
sealed class FixtureModule(string id,bool data):IProductModule
{
 public string Id=>id;public string Version=>"1";public bool RequiresDataAdmission=>data;
 public Task StartAsync(JsonElement settings,CancellationToken stop)=>Task.CompletedTask;
 public Task StopAsync(CancellationToken stop)=>Task.CompletedTask;public ValueTask DisposeAsync()=>ValueTask.CompletedTask;
}
