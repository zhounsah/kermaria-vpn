using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record ConfigurationEntry(string Actor,string Reason,DateTimeOffset At,ProductConfiguration Configuration);
public sealed record ConfigurationHistory(ConfigurationEntry[] Entries);
public sealed class ConfigurationStore
{
    private readonly string directory,path,lockPath;
    private readonly bool machineOwned;
    private static readonly JsonSerializerOptions Options=new(){PropertyNamingPolicy=JsonNamingPolicy.CamelCase,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,WriteIndented=true};
    public ConfigurationStore(string directory){if(!Path.IsPathFullyQualified(directory))throw new InvalidDataException("Explicit absolute data directory required");this.directory=Path.GetFullPath(directory);path=Path.Combine(this.directory,"configuration-history.json");lockPath=Path.Combine(this.directory,"configuration.lock");StorageSecurity.EnsurePrivateDirectory(this.directory);machineOwned=StorageSecurity.HasCommonMachineOwner(this.directory);}
    public static void Unique(JsonElement root){if(root.ValueKind==JsonValueKind.Object){var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);foreach(var p in root.EnumerateObject()){if(!keys.Add(p.Name))throw new InvalidDataException("Duplicate JSON field");Unique(p.Value);}}else if(root.ValueKind==JsonValueKind.Array)foreach(var item in root.EnumerateArray())Unique(item);}
    private ConfigurationHistory History()
    {
        if(!File.Exists(path))return new([]);
        StorageSecurity.Verify(directory,false);StorageSecurity.Verify(path,false);if(machineOwned)StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);
        byte[] bytes=File.ReadAllBytes(path);if(bytes.Length>16777216)throw new InvalidDataException("Configuration history bound exceeded");using var doc=JsonDocument.Parse(bytes);Unique(doc.RootElement);
        var h=doc.Deserialize<ConfigurationHistory>(Options)??throw new InvalidDataException("Invalid history");ulong previous=0;foreach(var e in h.Entries){ProductConfiguration.Validate(e.Configuration);if(e.Configuration.Revision!=checked(previous+1))throw new InvalidDataException("History revision discontinuity");previous=e.Configuration.Revision;}return h;
    }
    public ProductConfiguration Read()=>History().Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty;
    public ProductConfiguration ReadRevision(ulong revision)=>revision==0?ProductConfiguration.Empty:History().Entries.SingleOrDefault(x=>x.Configuration.Revision==revision)?.Configuration??throw new InvalidDataException("Unknown configuration revision");
    public ProductConfiguration Commit(ProductConfiguration next,ulong expected,string actor,string reason)
    {
        if(string.IsNullOrWhiteSpace(actor)||actor.Length>256||string.IsNullOrWhiteSpace(reason)||reason.Length>1024)throw new InvalidDataException("Explicit administrator and audit reason required");
        var identities=new HubIdentityDirectory(directory);
        using var identityScopeLock=identities.LockForScopeChange();
        StorageSecurity.Verify(directory,false);StorageSecurity.VerifyFileIfPresent(lockPath);
        if(machineOwned){StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);}
        using var exclusive=OpenStoreFile(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileOptions.None);
        var history=History();var current=history.Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty;
        if(current.Revision!=expected)throw new InvalidOperationException("Configuration revision conflict");
        if(current.TrustAnchors.Any(anchor=>!next.TrustAnchors.Contains(anchor)))throw new InvalidDataException("Established trust cannot be removed/replaced by ordinary configuration rollback; an explicit trust-transition provider is required");
        next=next with{Revision=checked(expected+1)};ProductConfiguration.Validate(next);
        HubIdentityDirectory.Validate(identities.Read(),next);
        var updated=new ConfigurationHistory([..history.Entries,new(actor,reason,DateTimeOffset.UtcNow,next)]);
        byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(updated,Options);if(bytes.Length>16777216)throw new InvalidDataException("Configuration history bound exceeded");
        string temporary=Path.Combine(directory,"configuration-"+Guid.NewGuid().ToString("N")+".tmp");
        using(var file=OpenStoreFile(temporary,FileMode.CreateNew,FileAccess.Write,FileOptions.WriteThrough)){file.Write(bytes);file.Flush(true);}
        File.Move(temporary,path,true);return next;
    }
    private FileStream OpenStoreFile(string filePath,FileMode mode,FileAccess access,FileOptions options)
    {
        if(machineOwned&&OperatingSystem.IsWindows())
            return new FileInfo(filePath).Create(mode,FileSystemRights.FullControl,FileShare.None,4096,options,StorageSecurity.CreateMachineCredentialSecurity());
        return new FileStream(filePath,mode,access,FileShare.None,4096,options);
    }
    public ProductConfiguration Rollback(ulong revision,ulong expected,string actor,string reason)
    {
        var source=revision==0?ProductConfiguration.Empty:History().Entries.SingleOrDefault(x=>x.Configuration.Revision==revision)?.Configuration??throw new InvalidDataException("Unknown configuration revision");
        // Restore configuration as a NEW version; never rewind trust/replay journals.
        return Commit(source,expected,actor,reason);
    }
    public static ProductConfiguration Parse(byte[] bytes){using var doc=JsonDocument.Parse(bytes);Unique(doc.RootElement);var c=doc.Deserialize<ProductConfiguration>(Options)??throw new InvalidDataException();ProductConfiguration.Validate(c);return c;}
}
