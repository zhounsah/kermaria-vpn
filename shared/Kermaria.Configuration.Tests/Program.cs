using System.Text.Json;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Reflection;
using Kermaria.Configuration;
int checks=0;
if (args is ["--local-passwords"])
{
    LocalPasswordTests.Run();
    return;
}
if (args is ["--ha-external-exclusion", var exclusionFixture])
{
    await HaExternalExclusionTests.RunAsync(exclusionFixture);
    return;
}
if (args is ["--ha-coordination"])
{
    HaCoordinationTests.Run();
    return;
}
void Check(bool result){checks++;if(!result)throw new Exception("Commercial empty/configuration invariant failed");}
void Reject(Action action){try{action();}catch(Exception e)when(e is InvalidDataException or InvalidOperationException or JsonException or IOException){checks++;return;}throw new Exception("Invalid administrative change accepted");}
if (args is ["--ingress-runtime-protocol"])
{
    await IngressRuntimeProtocolTests.RunAsync();
    return;
}
if (args is ["--ingress-preference"])
{
    string digest = new('a', 64), otherDigest = new('b', 64);
    string[] backends = ["relay-a", "relay-b"];
    var id = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
    var expected = new IngressPreferenceState(IngressPreferenceState.Schema, digest, 1, backends[1], id, otherDigest);
    byte[] bytes = expected.Serialize();
    Check(IngressPreferenceState.Parse(bytes, digest.ToUpperInvariant(), backends) == expected);
    Check(IngressPreferenceState.Parse((expected with { Revision = 2, PreferredBackendId = backends[0] }).Serialize(),
        digest, backends).PreferredBackendId == backends[0]);
    string preferenceConfigPath = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "config.json"));
    Check(Path.GetFileName(IngressPreferenceState.PathFor(preferenceConfigPath, digest.ToUpperInvariant())) == $"preference-{digest}.json");
    Check(IngressPreferenceState.PathFor(preferenceConfigPath, digest) != IngressPreferenceState.PathFor(preferenceConfigPath, otherDigest));
    Reject(() => IngressPreferenceState.PathFor("config.json", digest));
    Reject(() => IngressPreferenceState.PathFor(preferenceConfigPath, "missing"));
    Reject(() => IngressPreferenceState.Parse(bytes, otherDigest, backends));
    Reject(() => IngressPreferenceState.Parse(bytes, digest, ["relay-a", "RELAY-B"]));
    Reject(() => IngressPreferenceState.Parse(new byte[4097], digest, backends));
    Reject(() => IngressPreferenceState.Parse([], digest, backends));
    Reject(() => (expected with { Revision = 0 }).Serialize());
    Reject(() => (expected with { OperationId = Guid.Empty }).Serialize());
    Reject(() => (expected with { PreferredBackendId = "relay\n" }).Serialize());
    Reject(() => (expected with { RequestSha256 = otherDigest.ToUpperInvariant() }).Serialize());
    string json = System.Text.Encoding.UTF8.GetString(bytes);
    foreach (string malformed in new[]
    {
        json[..^1] + ",\"revision\":9}", json[..^1] + ",\"unrecognized\":true}",
        json.Replace(id.ToString("D"), id.ToString("D").ToUpperInvariant()), "{}"
    })
        Reject(() => IngressPreferenceState.Parse(System.Text.Encoding.UTF8.GetBytes(malformed), digest, backends));
    Console.WriteLine($"PASS {checks} ingress preference format checks; exact configuration scope and allowed backend IDs.");
    return;
}
if (args is ["--ha-replication", var replicationFixture])
{
    await HaReplicationTests.RunAsync(replicationFixture);
    return;
}
if (args is ["--ha-configuration-store", var configurationFixture])
{
    await HaConfigurationStoreTests.RunAsync(configurationFixture);
    return;
}
if (args is ["--ha-authority", var authorityFixture])
{
    await HaAuthorityTests.RunAsync(authorityFixture);
    return;
}
if (args is ["--ha-competing-process", var peerFixture])
{
    HaAuthorityTests.CheckCompetingProcess(peerFixture);
    return;
}
if (args is ["--ha-crash-transfer", var crashFixture])
{
    await HaAuthorityTests.CheckInterruptedTransferAsync(crashFixture);
    return;
}
if (args is ["--ha-crash-transfer-peer", var preparedFixture])
{
    await HaAuthorityTests.HoldInterruptedTransferAsync(preparedFixture);
    return;
}
if(args.Length==1&&args[0]=="--machine-security-descriptor")
{
 if(!OperatingSystem.IsWindows())throw new PlatformNotSupportedException();
 WindowsStorageTests.CheckMachineDescriptors(Check);
 Console.WriteLine($"PASS {checks} machine storage descriptor assertions; no filesystem or service mutation");
 return;
}
string root=Path.GetFullPath(args[0]);Directory.CreateDirectory(root);
string storeDirectory=Path.Combine(root,Guid.NewGuid().ToString("N"));
var store=new ConfigurationStore(storeDirectory);
var empty=store.Read();ProductConfiguration.Validate(empty);
Check(empty.Revision==0&&!empty.DataConfigured&&empty.Organizations.Length==0&&empty.Hubs.Length==0&&empty.AddressPools.Length==0&&empty.Transports.Length==0&&empty.Modules.Length==0&&empty.PkiProviders.Length==0&&empty.TrustAnchors.Length==0);
// Independent configuration fixtures only; no host/network/module is changed.
var owned=empty with{Organizations=[new("customer","Customer")],Hubs=[new("branch","customer","L3")]};
var first=store.Commit(owned,0,"fixture-admin","explicit fixture configuration");Check(first.Revision==1);
HubIdentityCertificateTests.Run(store, storeDirectory, Check, Reject);
if(OperatingSystem.IsWindows())WindowsStorageTests.CheckCurrentOwnedStore(storeDirectory,Check);
Reject(()=>store.Commit(owned,0,"fixture-admin","stale CAS"));
var second=store.Commit(owned with{Routes=[new("192.0.2.0/24",null)]},1,"fixture-admin","explicit route proposal");Check(second.Revision==2);
var rollback=store.Rollback(1,2,"fixture-admin","restore prior configuration as a new revision");Check(rollback.Revision==3&&rollback.Routes.Length==0);
Check(new ConfigurationStore(storeDirectory).Read().Revision==3);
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

[SupportedOSPlatform("windows")]
static class WindowsStorageTests
{
 public static void CheckMachineDescriptors(Action<bool> check)
 {
  var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
  var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
  var acl=StorageSecurity.CreateMachineDirectorySecurity();
  check(admins.Equals(acl.GetOwner(typeof(SecurityIdentifier)))&&acl.AreAccessRulesProtected);
  var rules=acl.GetAccessRules(true,true,typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
  check(rules.Length==2&&rules.All(r=>r.AccessControlType==AccessControlType.Allow&&r.FileSystemRights==FileSystemRights.FullControl&&r.InheritanceFlags==(InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit)&&r.PropagationFlags==PropagationFlags.None));
  check(rules.Any(r=>admins.Equals(r.IdentityReference))&&rules.Any(r=>system.Equals(r.IdentityReference)));
  var credential=StorageSecurity.CreateMachineCredentialSecurity();
  check(admins.Equals(credential.GetOwner(typeof(SecurityIdentifier)))&&credential.AreAccessRulesProtected);
  var fileRules=credential.GetAccessRules(true,true,typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
  check(fileRules.Length==2&&fileRules.All(r=>r.AccessControlType==AccessControlType.Allow&&r.FileSystemRights==FileSystemRights.FullControl&&r.InheritanceFlags==InheritanceFlags.None&&r.PropagationFlags==PropagationFlags.None));
  check(fileRules.Any(r=>admins.Equals(r.IdentityReference))&&fileRules.Any(r=>system.Equals(r.IdentityReference)));
  StorageSecurity.VerifyWindowsAcl(credential,system.Value,true,true);check(true);
  var badOwner=StorageSecurity.CreateMachineCredentialSecurity();badOwner.SetOwner(new SecurityIdentifier(WellKnownSidType.WorldSid,null));
  bool rejectedOwner=false;try{StorageSecurity.VerifyWindowsAcl(badOwner,system.Value,true,true);}catch(InvalidDataException){rejectedOwner=true;}check(rejectedOwner);
  var badAcl=StorageSecurity.CreateMachineCredentialSecurity();badAcl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid,null),FileSystemRights.Write,AccessControlType.Allow));
  bool rejectedAcl=false;try{StorageSecurity.VerifyWindowsAcl(badAcl,system.Value,true,true);}catch(InvalidDataException){rejectedAcl=true;}check(rejectedAcl);
 }

 public static void CheckCurrentOwnedStore(string directory,Action<bool> check)
 {
  using var identity=WindowsIdentity.GetCurrent();
  var current=identity.User??throw new Exception("Current SID unavailable");
  var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
  var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
  var verify=typeof(StorageSecurity).GetMethod("VerifyAs",BindingFlags.Static|BindingFlags.NonPublic,null,[typeof(string),typeof(bool),typeof(string)],null)
   ??throw new Exception("StorageSecurity.VerifyAs(path, confidential, currentSid) is not implemented");
  foreach(string name in new[]{"configuration.lock","configuration-history.json"})
  {
   string path=Path.Combine(directory,name);
   check(File.Exists(path));
   var acl=new FileInfo(path).GetAccessControl();
   check(current.Equals(acl.GetOwner(typeof(SecurityIdentifier))));
   InvokeVerifyAs(verify,path,current.Value);check(true);
   if(!current.Equals(system)&&!current.Equals(admins))
   {
    bool rejected=false;
    try{InvokeVerifyAs(verify,path,system.Value);}catch(InvalidDataException){rejected=true;}
    check(rejected);
   }
   else Console.WriteLine($"SKIP simulated LocalSystem rejection for {name}: fixture owner is a machine principal");
  }
 }

 private static void InvokeVerifyAs(MethodInfo verify,string path,string sid)
 {
  try{verify.Invoke(null,[path,false,sid]);}
  catch(TargetInvocationException e) when(e.InnerException is not null){System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(e.InnerException).Throw();throw;}
 }
}
