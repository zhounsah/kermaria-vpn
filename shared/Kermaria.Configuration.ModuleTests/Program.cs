using System.Text.Json;
using Kermaria.Configuration;
int checks = 0;
void Check(bool ok) { if (!ok) throw new Exception("fixture assertion failed"); checks++; }
void Reject(Action f) { try { f(); } catch (InvalidDataException) { checks++; return; } throw new Exception("unsafe input accepted"); }
var root = Path.GetFullPath(args[0]);
var pin = new string('a', 64); var hash = new string('b', 64);
var file = new ModulePackageFile("example.dll", hash, pin, false);
var package = new PackageManifest(root, "example.dll", "Example.Module", [file]);
var settings = JsonSerializer.SerializeToElement(new { });
var c = ProductConfiguration.Empty with { TrustAnchors = [new("fixture", "module-code", "x509-certificate", pin)], Modules = [new("example", "1", [], false, settings, package)] };
ProductConfiguration.Validate(c); Check(true);
Reject(() => ProductConfiguration.Validate(c with { Modules = [c.Modules[0] with { Package = package with { Files = [file with { FileName = "../example.dll" }] } }] }));
Reject(() => ProductConfiguration.Validate(c with { Modules = [c.Modules[0] with { Package = package with { Files = [file, file with { FileName = "EXAMPLE.DLL" }] } }] }));
Reject(() => ProductConfiguration.Validate(c with { Modules = [c.Modules[0] with { Package = package with { Files = [file with { SignerCertificateSha256 = hash }] } }] }));
Reject(() => ProductConfiguration.Validate(c with { Modules = [c.Modules[0] with { Package = package with { Files = [file with { Sha256 = "xyz" }] } }] }));
Reject(() => ProductConfiguration.Validate(c with { Modules = [c.Modules[0] with { Package = package with { EntryPoint = "missing.dll" } }] }));
Reject(() => ModuleLoader.Load(new("example.dll", hash, pin, "Example.Module"), c));
Check(new ModuleRegistry().State("example") == "Unavailable");
var fixtureDir = Path.Combine(root, "module-test-" + Guid.NewGuid().ToString("N"));
var store = new ConfigurationStore(fixtureDir);
var saved = store.Commit(c, 0, "fixture", "persist manifest");
var restored = new ConfigurationStore(fixtureDir).Read();
Check(restored.Revision == saved.Revision && restored.Modules[0].Package?.Files[0] == file);
try { store.Commit(c, 0, "fixture", "stale revision"); throw new Exception("stale CAS accepted"); }
catch (InvalidOperationException) { checks++; }
Console.WriteLine($"PASS {checks} manifest, persistence, CAS and legacy fail-closed fixture checks");
if(args.Length>=3)
{
    // Explicit test-only signature callback. No certificate/private key is
    // generated or trusted; production LoadPackage never accepts this callback.
    int signatures=0;
    IProductModule LoadFixture(PackageManifest manifest,ProductConfiguration config)=>ModuleLoader.LoadPackageCore(manifest,config,(_,_,_)=>signatures++);
    PackageManifest Package(string source,string name)
    {
        string dir=Path.Combine(root,name+Guid.NewGuid().ToString("N"));StorageSecurity.EnsurePrivateDirectory(dir);
        string path=Path.Combine(dir,"NeutralFixtureModule.dll");File.Copy(source,path);
        return new(dir,"NeutralFixtureModule.dll","IndependentFixture.Module",[new("NeutralFixtureModule.dll",Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))),pin,false)]);
    }
    var firstPackage=Package(args[1],"first");var secondPackage=Package(args[2],"second");
    var packageStore=new ConfigurationStore(Path.Combine(root,"packages"+Guid.NewGuid().ToString("N")));
    var initial=packageStore.Commit(ProductConfiguration.Empty with{TrustAnchors=c.TrustAnchors,Modules=[new("example","1",[],true,settings)]},0,"fixture","configure identity without implicit install");
    var registry=new ModuleRegistry(LoadFixture);
    await registry.InstallPackageAsync(packageStore,firstPackage,initial.Revision,"fixture","explicit package install",default);
    Check(packageStore.Read().Revision==2&&registry.State("example")=="Stopped");
    await registry.ActivateAsync(packageStore.Read,"example",default);Check(registry.State("example")=="Running");
    try{await registry.InstallPackageAsync(packageStore,secondPackage,2,"fixture","must not replace a running module",default);throw new Exception("running update accepted");}catch(InvalidOperationException){checks++;}
    await registry.DeactivateAsync(packageStore.Read(),"example",default);
    await registry.InstallPackageAsync(packageStore,secondPackage,2,"fixture","explicit stopped update",default);
    Check(packageStore.Read().Revision==3&&packageStore.Read().Modules[0].Version=="2");
    // Restore the actual persisted package configuration into a fresh host.
    var restoredRegistry=new ModuleRegistry(LoadFixture);restoredRegistry.RestoreConfiguredPackages(packageStore.Read());
    Check(restoredRegistry.State("example")=="Stopped");await restoredRegistry.ActivateAsync(packageStore.Read,"example",default);Check(restoredRegistry.State("example")=="Running");await restoredRegistry.DeactivateAsync(packageStore.Read(),"example",default);
    var extra=Package(args[1],"extra");File.WriteAllText(Path.Combine(extra.RootDirectory,"undeclared.txt"),"independent fixture");Reject(()=>LoadFixture(extra,packageStore.Read()));
    var damaged=Package(args[1],"damaged");File.WriteAllBytes(Path.Combine(damaged.RootDirectory,damaged.EntryPoint),[1,2,3]);Reject(()=>LoadFixture(damaged,packageStore.Read()));
    Check(signatures>=3);
    Reject(()=>registry.Rollback(packageStore,2,packageStore.Read().Revision,"fixture","ordinary rollback must not leave stale loaded code"));
    await registry.InstallPackageAsync(packageStore,firstPackage,packageStore.Read().Revision,"fixture","explicit verified package rollback",default);
    Check(packageStore.Read().Modules[0].Version=="1");
    // Uninstall is CAS guarded, preserves history and trust, and requires explicit reinstall for rollback.
    try{await registry.UninstallPackageAsync(packageStore,"example",1,"fixture","stale uninstall",default);throw new Exception("stale uninstall accepted");}catch(InvalidOperationException){checks++;}
    await registry.ActivateAsync(packageStore.Read,"example",default);
    try{await registry.UninstallPackageAsync(packageStore,"example",packageStore.Read().Revision,"fixture","running uninstall",default);throw new Exception("running uninstall accepted");}catch(InvalidOperationException){checks++;}
    await registry.DeactivateAsync(packageStore.Read,"example",default);
    var beforeUninstall=packageStore.Read();
    var dependent=beforeUninstall with{Modules=[..beforeUninstall.Modules,new("dependent","1",["example"],false,settings)]};
    registry.Reconfigure(packageStore,dependent,beforeUninstall.Revision,"fixture","add dependent");
    try{await registry.UninstallPackageAsync(packageStore,"example",packageStore.Read().Revision,"fixture","dependent uninstall",default);throw new Exception("dependent uninstall accepted");}catch(InvalidOperationException){checks++;}
    var withoutDependent=packageStore.Read() with{Modules=[packageStore.Read().Modules[0]]};
    registry.Reconfigure(packageStore,withoutDependent,packageStore.Read().Revision,"fixture","remove dependent");
    var prior=packageStore.Read();
    var uninstalled=await registry.UninstallPackageAsync(packageStore,"example",prior.Revision,"fixture","explicit uninstall",default);
    Check(!uninstalled.CleanupRequired&&registry.State("example")=="Unavailable"&&packageStore.Read().Modules[0].Package is null&&packageStore.Read().TrustAnchors.SequenceEqual(prior.TrustAnchors));
    Check(packageStore.ReadRevision(prior.Revision).Modules[0].Package is not null);
    Reject(()=>registry.Rollback(packageStore,prior.Revision,uninstalled.Revision,"fixture","rollback cannot silently reload code"));
    await registry.InstallPackageAsync(packageStore,firstPackage,uninstalled.Revision,"fixture","explicit reinstall",default);
    Check(registry.State("example")=="Stopped"&&packageStore.Read().Modules[0].Package is not null);

    var failureStore=new ConfigurationStore(Path.Combine(root,"start-failure"+Guid.NewGuid().ToString("N")));
    failureStore.Commit(ProductConfiguration.Empty with{TrustAnchors=c.TrustAnchors,Modules=[new("example","1",[],true,settings)]},0,"fixture","failure fixture");
    var cleanFixture=new FailingStartFixture(false);var cleanRegistry=new ModuleRegistry((_,_)=>cleanFixture);
    await cleanRegistry.InstallPackageAsync(failureStore,firstPackage,1,"fixture","install failure fixture",default);
    try{await cleanRegistry.ActivateAsync(failureStore.Read,"example",default);throw new Exception("start unexpectedly passed");}catch(IOException){checks++;}
    Check(cleanFixture.Stops==1&&cleanRegistry.State("example")=="Stopped");
    var failedCleanupStore=new ConfigurationStore(Path.Combine(root,"start-quarantine"+Guid.NewGuid().ToString("N")));
    failedCleanupStore.Commit(ProductConfiguration.Empty with{TrustAnchors=c.TrustAnchors,Modules=[new("example","1",[],true,settings)]},0,"fixture","quarantine fixture");
    var unsafeFixture=new FailingStartFixture(true);var unsafeRegistry=new ModuleRegistry((_,_)=>unsafeFixture);
    await unsafeRegistry.InstallPackageAsync(failedCleanupStore,firstPackage,1,"fixture","install quarantine fixture",default);
    try{await unsafeRegistry.ActivateAsync(failedCleanupStore.Read,"example",default);throw new Exception("start unexpectedly passed");}catch(IOException){checks++;}
    Check(unsafeFixture.Stops==1&&unsafeRegistry.State("example")=="CleanupRequired");
    try{unsafeRegistry.Reconfigure(failedCleanupStore,failedCleanupStore.Read(),2,"fixture","blocked");throw new Exception("quarantine reconfigure accepted");}catch(InvalidOperationException){checks++;}
    try{await unsafeRegistry.InstallPackageAsync(failedCleanupStore,secondPackage,2,"fixture","blocked",default);throw new Exception("quarantine install accepted");}catch(InvalidOperationException){checks++;}
    try{await unsafeRegistry.UninstallPackageAsync(failedCleanupStore,"example",2,"fixture","blocked",default);throw new Exception("quarantine uninstall accepted");}catch(InvalidOperationException){checks++;}
    var renamed=Package(args[1],"renamed");File.Move(Path.Combine(renamed.RootDirectory,renamed.EntryPoint),Path.Combine(renamed.RootDirectory,"module.bin"));
    Reject(()=>LoadFixture(renamed with{EntryPoint="module.bin",Files=[renamed.Files[0] with{FileName="module.bin"}]},packageStore.Read()));
    var disposeStore=new ConfigurationStore(Path.Combine(root,"dispose"+Guid.NewGuid().ToString("N")));
    disposeStore.Commit(ProductConfiguration.Empty with{TrustAnchors=c.TrustAnchors,Modules=[new("example","1",[],true,settings)]},0,"fixture","prepare disposal failure fixture");
    int loads=0;var disposalRegistry=new ModuleRegistry((_,_)=>new ThrowingDisposeFixture(++loads==1?"1":"2",loads==1));
    await disposalRegistry.InstallPackageAsync(disposeStore,firstPackage,1,"fixture","first fixture",default);
    var committedWarning=await disposalRegistry.InstallPackageAsync(disposeStore,secondPackage,2,"fixture","second fixture",default);
    Check(committedWarning.CleanupRequired&&committedWarning.Revision==3&&disposeStore.Read().Modules[0].Version=="2"&&disposalRegistry.State("example")=="CleanupRequired");
    try{await disposalRegistry.ActivateAsync(disposeStore.Read,"example",default);throw new Exception("activation after failed cleanup");}catch(InvalidOperationException){checks++;}
    Console.WriteLine($"PASS {checks} total module fixture assertions including real collectible .NET load, dependencies, stopped update, restart and default-stopped restore; signature callback is test-only, no PKI or real data module");
    if(args.Length>=5)
    {
        PackageManifest NativePackage(string name,bool includeHelper=true,bool delay=false)
        {
            string dir=Path.Combine(root,name+Guid.NewGuid().ToString("N"));StorageSecurity.EnsurePrivateDirectory(dir);
            File.Copy(args[3],Path.Combine(dir,"NeutralFixtureModule.dll"));File.Copy(Path.Combine(args[4],"fixture-parent.dll"),Path.Combine(dir,"fixture-parent.dll"));
            if(includeHelper)File.Copy(Path.Combine(args[4],"libfixture-helper.dll"),Path.Combine(dir,"libfixture-helper.dll"));
            if(delay){string path=Path.Combine(dir,"fixture-parent.dll");byte[] bytes=File.ReadAllBytes(path);int pe=BitConverter.ToInt32(bytes,0x3c);int entry=pe+4+20+112+13*8;BitConverter.GetBytes(1).CopyTo(bytes,entry);BitConverter.GetBytes(32).CopyTo(bytes,entry+4);File.WriteAllBytes(path,bytes);}
            return new(dir,"NeutralFixtureModule.dll","IndependentFixture.Module",Directory.GetFiles(dir).Select(path=>new ModulePackageFile(Path.GetFileName(path),Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))),pin,Path.GetFileName(path)!="NeutralFixtureModule.dll")).ToArray());
        }
        Reject(()=>LoadFixture(NativePackage("missing-helper",false),packageStore.Read()));
        Reject(()=>LoadFixture(NativePackage("delayed",true,true),packageStore.Read()));
        var nativeA=LoadFixture(NativePackage("native-a"),packageStore.Read());var nativeB=LoadFixture(NativePackage("native-b"),packageStore.Read());
        try{
            await nativeA.StartAsync(settings,default);Check(true);
            bool blocked=false;try{await nativeB.StartAsync(settings,default);}catch(Exception error)when(error is DllNotFoundException or InvalidDataException or TypeInitializationException){blocked=true;}
            Check(blocked);
        }finally{await nativeA.StopAsync(default);await nativeB.StopAsync(default);await nativeA.DisposeAsync();await nativeB.DisposeAsync();}
        Console.WriteLine($"PASS {checks} total assertions including actual independent Win32 transitive-DLL fixture, activation-time package collision and delayed-import refusal; test signature callback only, no real PKI/VPN");
    }
}
sealed class ThrowingDisposeFixture(string version,bool throws):IProductModule
{
 public string Id=>"example";public string Version=>version;public bool RequiresDataAdmission=>false;
 public Task StartAsync(JsonElement settings,CancellationToken stop)=>Task.CompletedTask;public Task StopAsync(CancellationToken stop)=>Task.CompletedTask;
 public ValueTask DisposeAsync()=>throws?ValueTask.FromException(new IOException("independent fixture disposal failure")):ValueTask.CompletedTask;
}

sealed class FailingStartFixture(bool stopThrows):IProductModule
{
 public string Id=>"example";public string Version=>"1";public bool RequiresDataAdmission=>false;public int Stops {get;private set;}
 public Task StartAsync(JsonElement settings,CancellationToken stop)=>Task.FromException(new IOException("partial start fixture"));
 public Task StopAsync(CancellationToken stop){Stops++;if(stop.CanBeCanceled)throw new Exception("cleanup must not reuse cancellation");return stopThrows?Task.FromException(new IOException("cleanup fixture")):Task.CompletedTask;}
 public ValueTask DisposeAsync()=>ValueTask.CompletedTask;
}
