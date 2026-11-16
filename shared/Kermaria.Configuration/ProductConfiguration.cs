using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Kermaria.Configuration;

public sealed record Organization(string Id, string Name);
public sealed record Hub(string Id, string OrganizationId, string Layer = "client_selected", [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Name = null);
public sealed record NetworkRoute(string Prefix, string? NextHop);
public sealed record AccessRule(string Id, string OrganizationId, string HubId, string Action, string Protocol, string Source, string Destination, int? Port, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Description = null);
public sealed record AddressPool(string Id, string OrganizationId, string Prefix, string[] DnsServers, Dictionary<string,string> DhcpOptions, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Name = null);
public sealed record Transport(string Id, string ModuleId, string Address, int Port, string? PkiProviderId, bool Enabled, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Name = null);
// The administrator supplies a complete package description; nothing is installed by default.
public sealed record ModulePackageFile(string FileName, string Sha256, string SignerCertificateSha256, bool Native);
public sealed record PackageManifest(string RootDirectory, string EntryPoint, string TypeName, ModulePackageFile[] Files);
public sealed record ModuleConfiguration(string Id, string Version, string[] Dependencies, bool Enabled, JsonElement Settings, PackageManifest? Package = null);
public sealed record PkiProvider(string Id, string Kind, JsonElement Settings);
public sealed record TrustAnchor(string Id, string Purpose, string Kind, string Sha256);
public sealed record ProductConfiguration(int SchemaVersion, ulong Revision, Organization[] Organizations, Hub[] Hubs,
    AddressPool[] AddressPools, NetworkRoute[] Routes, AccessRule[] Acl, Transport[] Transports,
    ModuleConfiguration[] Modules, PkiProvider[] PkiProviders, TrustAnchor[] TrustAnchors)
{
    public static ProductConfiguration Empty => new(1,0,[],[],[],[],[],[],[],[],[]);
    public bool DataConfigured => Organizations.Length != 0 && Hubs.Length != 0 && Transports.Any(x=>x.Enabled) && TrustAnchors.Any(x=>x.Purpose=="data-policy");
    public static bool Id(string? id) => id is { Length: >0 and <=128 } && Regex.IsMatch(id,"^[A-Za-z0-9][A-Za-z0-9_.-]*$",RegexOptions.CultureInvariant);
    public static void Validate(ProductConfiguration c)
    {
        if(c.SchemaVersion!=1 || c.Organizations is null || c.Hubs is null || c.AddressPools is null || c.Routes is null || c.Acl is null || c.Transports is null || c.Modules is null || c.PkiProviders is null || c.TrustAnchors is null)throw new InvalidDataException("Complete configuration schema required");
        if(c.Organizations.Any(x=>x is null)||c.Hubs.Any(x=>x is null)||c.AddressPools.Any(x=>x is null)||c.Routes.Any(x=>x is null)||c.Acl.Any(x=>x is null)||c.Transports.Any(x=>x is null)||c.Modules.Any(x=>x is null)||c.PkiProviders.Any(x=>x is null)||c.TrustAnchors.Any(x=>x is null))throw new InvalidDataException("Null configuration objects are invalid");
        static void Unique(IEnumerable<string> values){var array=values.ToArray();if(array.Length>4096 || array.Any(x=>!Id(x)) || array.Distinct(StringComparer.Ordinal).Count()!=array.Length)throw new InvalidDataException("Duplicate/invalid configured identity");}
        Unique(c.Organizations.Select(x=>x.Id));Unique(c.Hubs.Select(x=>x.Id));Unique(c.AddressPools.Select(x=>x.Id));Unique(c.Acl.Select(x=>x.Id));Unique(c.Transports.Select(x=>x.Id));Unique(c.Modules.Select(x=>x.Id));Unique(c.PkiProviders.Select(x=>x.Id));Unique(c.TrustAnchors.Select(x=>x.Id));
        var organizations=c.Organizations.Select(x=>x.Id).ToHashSet(StringComparer.Ordinal);
        var hubs=c.Hubs.ToDictionary(x=>x.Id,StringComparer.Ordinal);var modules=c.Modules.ToDictionary(x=>x.Id,StringComparer.Ordinal);
        if(c.Organizations.Any(x=>string.IsNullOrWhiteSpace(x.Name)||x.Name.Length>256))throw new InvalidDataException("Organization name required");
        if(c.Hubs.Any(x=>x.Name is {Length: >256})||c.AddressPools.Any(x=>x.Name is {Length: >256})||c.Acl.Any(x=>x.Description is {Length: >512})||c.Transports.Any(x=>x.Name is {Length: >256}))throw new InvalidDataException("Display name or description too long");
        if(c.Hubs.Any(x=>!organizations.Contains(x.OrganizationId)||x.Layer is not("L2" or "L3" or "client_selected")))throw new InvalidDataException("Hub organization/layer invalid");
        foreach(var pool in c.AddressPools){if(!organizations.Contains(pool.OrganizationId)||!IPNetwork.TryParse(pool.Prefix,out _)||pool.DnsServers is null||pool.DnsServers.Any(x=>!IPAddress.TryParse(x,out _))||pool.DhcpOptions is null)throw new InvalidDataException("Address pool/DNS/DHCP invalid");}
        foreach(var route in c.Routes)if(!IPNetwork.TryParse(route.Prefix,out _)||route.NextHop is not null&&!IPAddress.TryParse(route.NextHop,out _))throw new InvalidDataException("Route invalid");
        foreach(var rule in c.Acl)if(!organizations.Contains(rule.OrganizationId)||!hubs.TryGetValue(rule.HubId,out var hub)||hub.OrganizationId!=rule.OrganizationId||rule.Action is not("allow" or "deny")||rule.Protocol is not("tcp" or "udp" or "icmp" or "any")||!IPNetwork.TryParse(rule.Source,out _)||!IPNetwork.TryParse(rule.Destination,out _)||rule.Port is <1 or >65535)throw new InvalidDataException("ACL scope/protocol invalid");
        foreach(var provider in c.PkiProviders)if(!Id(provider.Kind)||provider.Settings.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("Explicit PKI provider/configuration required");
        foreach(var anchor in c.TrustAnchors)if(anchor.Purpose is not("data-policy" or "module-code" or "client-identity")||anchor.Kind is not("ed25519-public-key" or "x509-certificate")||anchor.Sha256.Length!=64||!anchor.Sha256.All(Uri.IsHexDigit))throw new InvalidDataException("Explicit owner trust anchor required");
        foreach(var transport in c.Transports)if(!modules.TryGetValue(transport.ModuleId,out var module)||!IPAddress.TryParse(transport.Address,out var ip)||IPAddress.IsLoopback(ip)&&transport.Enabled||transport.Port is <1 or >65535||transport.PkiProviderId is not null&&!c.PkiProviders.Any(x=>x.Id==transport.PkiProviderId)||transport.Enabled&&!module.Enabled)throw new InvalidDataException("Explicit transport/module and optional valid PKI reference required");
        var endpoints=c.Transports.Where(x=>x.Enabled).Select(x=>(IPAddress.Parse(x.Address),x.Port)).ToArray();if(endpoints.Distinct().Count()!=endpoints.Length)throw new InvalidDataException("Listener collision");
        foreach(var module in c.Modules){if(string.IsNullOrWhiteSpace(module.Version)||module.Dependencies is null||module.Dependencies.Distinct().Count()!=module.Dependencies.Length||module.Settings.ValueKind!=JsonValueKind.Object)throw new InvalidDataException("Module descriptor invalid");if(module.Package is not null)ValidatePackage(module.Package,c.TrustAnchors);foreach(string dependency in module.Dependencies)if(dependency==module.Id||!modules.TryGetValue(dependency,out var d)||module.Enabled&&!d.Enabled)throw new InvalidDataException("Module dependency missing/disabled");}
        var active=new HashSet<string>();var done=new HashSet<string>();
        void Visit(string id){if(done.Contains(id))return;if(!active.Add(id))throw new InvalidDataException("Module dependency cycle");foreach(string dependency in modules[id].Dependencies)Visit(dependency);active.Remove(id);done.Add(id);}
        foreach(string id in modules.Keys)Visit(id);
    }
    public static void ValidatePackage(PackageManifest package, TrustAnchor[] anchors)
    {
        static bool Digest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
        static bool FileName(string? value) => !string.IsNullOrWhiteSpace(value) &&
            value != "." && value != ".." && value.IndexOfAny(['/', '\\', ':']) < 0 &&
            value.Length <= 255 && value.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
            value == Path.GetFileName(value) && !value.EndsWith('.') && !value.EndsWith(' ');
        if (string.IsNullOrWhiteSpace(package.RootDirectory) || !Path.IsPathFullyQualified(package.RootDirectory) ||
            package.RootDirectory.StartsWith(@"\\", StringComparison.Ordinal) || !FileName(package.EntryPoint) ||
            string.IsNullOrWhiteSpace(package.TypeName) || package.TypeName.Length > 512 ||
            package.Files is null || package.Files.Length is < 1 or > 1024)
            throw new InvalidDataException("Explicit package manifest required");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in package.Files)
            if (file is null || !FileName(file.FileName) || !names.Add(file.FileName) ||
                !Digest(file.Sha256) || !Digest(file.SignerCertificateSha256) ||
                !anchors.Any(a => a.Purpose == "module-code" && a.Kind == "x509-certificate" &&
                    string.Equals(a.Sha256, file.SignerCertificateSha256, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("Package file or owner signer invalid");
        if (!package.Files.Any(f => !f.Native && string.Equals(f.FileName, package.EntryPoint, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Managed entry point absent from package");
    }

}

public interface IProductModule : IAsyncDisposable
{
    string Id { get; }
    string Version { get; }
    bool RequiresDataAdmission { get; }
    Task StartAsync(JsonElement administratorSettings,CancellationToken stop);
    Task StopAsync(CancellationToken stop);
}
public interface IPkiProvider
{
    string Id { get; }
    Task<bool> ValidateIdentityAsync(ReadOnlyMemory<byte> publicCertificate,CancellationToken stop);
}
public interface IDataAdmissionProvider
{
    Task<bool> VerifyCurrentPolicyAsync(ProductConfiguration configuration,CancellationToken stop);
}
public sealed record PackageInstallResult(ulong Revision,string State,bool CleanupRequired);

// Registry holds real implementations supplied explicitly. Config does not fake
// a Running state: activation is reported only after the implementation returns.
public sealed class ModuleRegistry
{
    private readonly Func<PackageManifest,ProductConfiguration,IProductModule> load;
    public ModuleRegistry():this(ModuleLoader.LoadPackage){}
    internal ModuleRegistry(Func<PackageManifest,ProductConfiguration,IProductModule> load){this.load=load;}
    private readonly Dictionary<string,IProductModule> installed=new(StringComparer.Ordinal);
    private readonly HashSet<string> running=new(StringComparer.Ordinal);
    private readonly SemaphoreSlim gate=new(1,1);
    private IDataAdmissionProvider? admission;
    private bool cleanupRequired;
    public object[] AvailableModules()
    {
        gate.Wait();
        try { lock(installed) return installed.Values.OrderBy(x=>x.Id,StringComparer.Ordinal).Select(x=>(object)new { id=x.Id,version=x.Version }).ToArray(); }
        finally { gate.Release(); }
    }
    public async Task<object> InspectPackageAsync(ConfigurationStore store,PackageManifest package,ulong expected,string actor,string reason,CancellationToken stop)
    {
        if(string.IsNullOrWhiteSpace(actor)||actor.Length>256||string.IsNullOrWhiteSpace(reason)||reason.Length>1024)throw new InvalidDataException("Explicit administrator and audit reason required");
        await gate.WaitAsync(stop);
        try
        {
            if(running.Count!=0||cleanupRequired)throw new InvalidOperationException("Stop modules and resolve cleanup before inspecting trusted code");
            var config=store.Read();if(config.Revision!=expected)throw new InvalidOperationException("Revision conflict");
            ProductConfiguration.ValidatePackage(package,config.TrustAnchors);
            string inspectionId=Guid.NewGuid().ToString("N");
            string manifestSha256=Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(package)));
            store.RecordModuleInspection(expected,actor,reason,inspectionId,manifestSha256,"intent","pending",null,null,cleanupRequired);
            string? id=null,version=null;bool inspected=false;
            try
            {
                // This explicit operation constructs only code authenticated by LoadPackage.
                // A durable intent exists BEFORE any constructor or identity getter executes.
                var module=load(package,config);
                try
                {
                    id=module.Id;version=module.Version;
                    if(!ProductConfiguration.Id(id)||string.IsNullOrWhiteSpace(version)||version.Length>128)throw new InvalidDataException("Module identity/version invalid");
                    if(store.Read().Revision!=expected)throw new InvalidOperationException("Revision conflict");
                }
                finally { try { await module.DisposeAsync(); } catch { cleanupRequired=true;throw; } }
                inspected=true;
                return new { id,version,activationPerformed=false,configurationCreated=false };
            }
            finally { store.RecordModuleInspection(expected,actor,reason,inspectionId,manifestSha256,"result",inspected?"inspected":"failed",id,version,cleanupRequired); }

        }
        finally { gate.Release(); }
    }
    public void Register(IProductModule module){gate.Wait();try{if(!ProductConfiguration.Id(module.Id)||!installed.TryAdd(module.Id,module))throw new InvalidDataException("Duplicate module implementation");}finally{gate.Release();}}
    public Task ActivateAsync(ProductConfiguration config,string id,CancellationToken stop)=>ActivateAsync(()=>config,id,stop);
    public async Task ActivateAsync(Func<ProductConfiguration> readConfiguration,string id,CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try {if(cleanupRequired)throw new InvalidOperationException("Previous module cleanup requires host restart before activation");var config=readConfiguration();ProductConfiguration.Validate(config);var desired=config.Modules.SingleOrDefault(x=>x.Id==id)??throw new InvalidDataException("Unconfigured module");IProductModule? actual;lock(installed)installed.TryGetValue(id,out actual);if(!desired.Enabled||desired.Dependencies.Any(x=>!running.Contains(x))||actual is null||actual.Version!=desired.Version)throw new InvalidDataException("Configured implementation/dependencies unavailable");if(actual.RequiresDataAdmission&&(admission is null||!await admission.VerifyCurrentPolicyAsync(config,stop)))throw new InvalidDataException("Actual current policy admission required; configuration is not a grant");if(!running.Contains(id)){try{await actual.StartAsync(desired.Settings,stop);}catch{try{await actual.StopAsync(CancellationToken.None);}catch{cleanupRequired=true;}throw;}running.Add(id);if(actual is IDataAdmissionProvider provider)admission=provider;}}
        finally{gate.Release();}
    }
    public Task DeactivateAsync(ProductConfiguration config,string id,CancellationToken stop)=>DeactivateAsync(()=>config,id,stop);
    public async Task DeactivateAsync(Func<ProductConfiguration> readConfiguration,string id,CancellationToken stop)
    {
        await gate.WaitAsync(stop);try{var config=readConfiguration();if(config.Modules.Any(x=>running.Contains(x.Id)&&x.Dependencies.Contains(id)))throw new InvalidDataException("A running module depends on this module");if(running.Contains(id)){var actual=installed[id];if(actual==admission&&running.Any(x=>installed[x].RequiresDataAdmission))throw new InvalidDataException("A running data module depends on admission");await actual.StopAsync(stop);running.Remove(id);if(actual==admission)admission=null;}}finally{gate.Release();}
    }
    public async Task<PackageInstallResult> InstallPackageAsync(ConfigurationStore store,PackageManifest package,ulong expected,string actor,string reason,CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try{if(running.Count!=0||cleanupRequired)throw new InvalidOperationException("Stop modules and resolve cleanup before package installation/update");var current=store.Read();if(current.Revision!=expected)throw new InvalidOperationException("Revision conflict");var loaded=load(package,current);bool registered=false;try{var desired=current.Modules.SingleOrDefault(x=>x.Id==loaded.Id)??throw new InvalidDataException("Administrator must configure the module identity first");var next=current with{Modules=current.Modules.Select(x=>x.Id==loaded.Id?x with{Version=loaded.Version,Package=package}:x).ToArray()};var committed=store.Commit(next,expected,actor,reason);installed.Remove(loaded.Id,out var old);installed[loaded.Id]=loaded;registered=true;if(old is not null){if(old==admission)admission=null;try{await old.DisposeAsync();}catch{cleanupRequired=true;}}return new(committed.Revision,cleanupRequired?"committed_stopped_cleanup_required":"installed_stopped_not_activated",cleanupRequired);}finally{if(!registered)await loaded.DisposeAsync();}}
        finally{gate.Release();}
    }
    public async Task<PackageInstallResult> UninstallPackageAsync(ConfigurationStore store,string id,ulong expected,string actor,string reason,CancellationToken stop)
    {
        await gate.WaitAsync(stop);
        try
        {
            if(running.Count!=0||cleanupRequired)throw new InvalidOperationException("Stop modules and resolve cleanup before package uninstall");
            var current=store.Read();
            if(current.Revision!=expected)throw new InvalidOperationException("Revision conflict");
            var desired=current.Modules.SingleOrDefault(x=>x.Id==id)??throw new InvalidDataException("Unconfigured module");
            if(desired.Package is null||!installed.TryGetValue(id,out var old))throw new InvalidOperationException("Module package is not installed");
            if(current.Modules.Any(x=>x.Dependencies.Contains(id)))throw new InvalidOperationException("A configured module depends on this module");
            var next=current with{Modules=current.Modules.Select(x=>x.Id==id?x with{Package=null}:x).ToArray()};
            var committed=store.Commit(next,expected,actor,reason);
            installed.Remove(id);
            if(old==admission)admission=null;
            try{await old.DisposeAsync();}catch{cleanupRequired=true;}
            return new(committed.Revision,cleanupRequired?"committed_uninstalled_cleanup_required":"uninstalled_stopped",cleanupRequired);
        }
        finally{gate.Release();}
    }
    public void RestoreConfiguredPackages(ProductConfiguration configuration)
    {
        gate.Wait();try{if(running.Count!=0||installed.Count!=0)throw new InvalidOperationException("Restore requires an empty stopped registry");foreach(var desired in configuration.Modules.Where(x=>x.Package is not null)){var module=load(desired.Package!,configuration);if(module.Id!=desired.Id||module.Version!=desired.Version){module.DisposeAsync().AsTask().GetAwaiter().GetResult();throw new InvalidDataException("Persisted package identity/version mismatch");}installed.Add(module.Id,module);}}finally{gate.Release();}
    }
    public string State(string id){gate.Wait();try{lock(installed)return cleanupRequired?"CleanupRequired":running.Contains(id)?"Running":installed.ContainsKey(id)?"Stopped":"Unavailable";}finally{gate.Release();}}
    public ProductConfiguration Reconfigure(ConfigurationStore store,ProductConfiguration next,ulong expected,string actor,string reason)
    {gate.Wait();try{if(running.Count!=0||cleanupRequired)throw new InvalidOperationException("Stop running modules before changing their effective configuration");if(Packages(store.Read())!=Packages(next))throw new InvalidDataException("Use explicit package install/update/rollback, not ordinary configuration replacement");return store.Commit(next,expected,actor,reason);}finally{gate.Release();}}
    public ProductConfiguration Rollback(ConfigurationStore store,ulong revision,ulong expected,string actor,string reason)
    {gate.Wait();try{if(running.Count!=0||cleanupRequired)throw new InvalidOperationException("Stop running modules before rollback");if(Packages(store.Read())!=Packages(store.ReadRevision(revision)))throw new InvalidDataException("Use explicit package rollback to reconcile loaded code");return store.Rollback(revision,expected,actor,reason);}finally{gate.Release();}}
    private static string Packages(ProductConfiguration c)=>JsonSerializer.Serialize(c.Modules.Where(x=>x.Package is not null).OrderBy(x=>x.Id).Select(x=>new{x.Id,x.Version,x.Package}));
}
