using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record ConfigurationOperation(Guid Id,string Sha256);
public sealed record LocalAccountsPublication(ulong Revision,string Sha256,
    [property: JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingDefault)] bool ImportedStandalone=false);
public sealed record LocalAccountMigrationPlan(ulong ConfigurationRevision,string ConfigurationSha256,ulong AccountRevision,string AccountSha256);
public sealed record LocalAccountMigrationResult(ulong ConfigurationRevision,ulong AccountRevision,bool AlreadyCommitted);
public sealed record ConfigurationEntry(string Actor,string Reason,DateTimeOffset At,ProductConfiguration Configuration,
    [property: JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] ConfigurationOperation? Operation=null,
    [property: JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] LocalAccountsPublication? LocalHubAccounts=null);
public sealed record ConfigurationHistory(ConfigurationEntry[] Entries)
{
    [JsonInclude, JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)]
    internal LocalHubAccounts.Snapshot? LocalHubAccounts { get; init; }
}
public sealed record ConfigurationMutationResult(ProductConfiguration Configuration,bool Applied);
public sealed record ConfigurationAuditEntry(string Actor, string Reason, DateTimeOffset At, string Revision);
public sealed record ConfigurationHistoryImage(ulong Revision,string Sha256,byte[] Payload)
{
    public bool ContainsLocalHubAccounts { get; init; }
}
public sealed record ConfigurationReplicaResult(ulong Revision,string Sha256,bool Applied);
public sealed class ConfigurationAuthorityUnavailableException : InvalidOperationException
{
    public ConfigurationAuthorityUnavailableException(string message, Exception? innerException=null) : base(message,innerException) { }
}
public sealed class ConfigurationStore
{
    private readonly string directory,path,lockPath;
    private readonly Func<HaRoleLease?>? configurationLease;
    private readonly bool machineOwned;
    private int haManaged;
    private static readonly JsonSerializerOptions Options=new(){PropertyNamingPolicy=JsonNamingPolicy.CamelCase,UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,WriteIndented=true};
    public ConfigurationStore(string directory) : this(directory,null) { }

    public ConfigurationStore(string directory,Func<HaRoleLease?>? configurationLease)
    {
        if(!Path.IsPathFullyQualified(directory))throw new InvalidDataException("Explicit absolute data directory required");
        this.directory=Path.GetFullPath(directory);
        this.configurationLease=configurationLease;
        path=Path.Combine(this.directory,"configuration-history.json");
        lockPath=Path.Combine(this.directory,"configuration.lock");
        StorageSecurity.EnsurePrivateDirectory(this.directory);
        machineOwned=StorageSecurity.HasCommonMachineOwner(this.directory);
        haManaged=configurationLease is not null||IsHaManaged(this.directory)?1:0;
    }
    public static string AuthorityDirectory(string directory)
    {
        if(!Path.IsPathFullyQualified(directory))throw new InvalidDataException("Explicit absolute data directory required");
        return Path.Combine(Path.GetFullPath(directory),"configuration-ha-authority");
    }
    public static bool IsHaManaged(string directory)
    {
        string authority=AuthorityDirectory(directory);
        return Present(Path.Combine(Path.GetFullPath(directory),"configuration-ha.json")) || Present(authority);
    }
    public bool RequiresAuthority()
    {
        if (Volatile.Read(ref haManaged) != 0) return true;
        if (!IsHaManaged(directory)) return false;
        Volatile.Write(ref haManaged, 1);
        return true;
    }
    private static bool Present(string path)
    {
        try { _=File.GetAttributes(path); return true; }
        catch(FileNotFoundException) { return false; }
        catch(DirectoryNotFoundException) { return false; }
    }
    public static void Unique(JsonElement root){if(root.ValueKind==JsonValueKind.Object){var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);foreach(var p in root.EnumerateObject()){if(!keys.Add(p.Name))throw new InvalidDataException("Duplicate JSON field");Unique(p.Value);}}else if(root.ValueKind==JsonValueKind.Array)foreach(var item in root.EnumerateArray())Unique(item);}
    private ConfigurationHistory History()
    {
        if(!Present(path))return new([]);
        StorageSecurity.Verify(directory,false);StorageSecurity.Verify(path,false);if(machineOwned)StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);
        using var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete);
        if(input.Length is <1 or >16777216)throw new InvalidDataException("Configuration history bound exceeded");
        byte[] bytes=new byte[checked((int)input.Length)];input.ReadExactly(bytes);
        if(input.ReadByte()!=-1)throw new InvalidDataException("Configuration history changed during read");
        using var doc=JsonDocument.Parse(bytes);Unique(doc.RootElement);
        var h=doc.Deserialize<ConfigurationHistory>(Options)??throw new InvalidDataException("Invalid history");
        ValidateHistory(h,doc.RootElement);return h;
    }
    private static void ValidateHistory(ConfigurationHistory history,JsonElement root)
    {
        if(history.Entries is null || history.Entries.Any(e=>e is null || e.Configuration is null ||
            string.IsNullOrWhiteSpace(e.Actor)||e.Actor.Length>256||string.IsNullOrWhiteSpace(e.Reason)||e.Reason.Length>1024))
            throw new InvalidDataException("Invalid history entry.");
        if(root.TryGetProperty("entries",out var entries) && entries.ValueKind==JsonValueKind.Array)
            foreach(var entry in entries.EnumerateArray())
            {
                if(entry.ValueKind==JsonValueKind.Object && entry.TryGetProperty("operation",out var operation) && operation.ValueKind!=JsonValueKind.Object)
                    throw new InvalidDataException("Invalid operation metadata.");
                if(entry.ValueKind==JsonValueKind.Object && entry.TryGetProperty("localHubAccounts",out var publication) && publication.ValueKind!=JsonValueKind.Object)
                    throw new InvalidDataException("Invalid local accounts metadata.");
            }
        if(root.TryGetProperty("localHubAccounts",out var snapshotField) && snapshotField.ValueKind!=JsonValueKind.Object)
            throw new InvalidDataException("Invalid local accounts snapshot.");
        var ids=new HashSet<Guid>();ulong previous=0, accountRevision=0;
        LocalAccountsPublication? lastAccounts=null;
        ProductConfiguration priorProduct=ProductConfiguration.Empty;
        foreach(var entry in history.Entries)
        {
            ProductConfiguration.Validate(entry.Configuration);
            if(entry.Configuration.Revision!=checked(previous+1))throw new InvalidDataException("History revision discontinuity");
            previous=entry.Configuration.Revision;
            if(entry.LocalHubAccounts is { } publication)
            {
                if((publication.ImportedStandalone ? lastAccounts is not null || publication.Revision==0 : publication.Revision!=checked(accountRevision+1)) || publication.Sha256 is not { Length:64 } ||
                    !publication.Sha256.All(char.IsAsciiHexDigitLower))
                    throw new InvalidDataException("Invalid local accounts publication.");
                if(publication.ImportedStandalone && !JsonSerializer.SerializeToUtf8Bytes(entry.Configuration,Options).AsSpan().SequenceEqual(
                    JsonSerializer.SerializeToUtf8Bytes(priorProduct with { Revision=entry.Configuration.Revision },Options)))
                    throw new InvalidDataException("Standalone import cannot change product configuration.");
                accountRevision=publication.Revision;
                lastAccounts=publication;
            }
            if(entry.Operation is { } op && (op.Id==Guid.Empty || op.Sha256 is not { Length:64 } ||
                !op.Sha256.All(char.IsAsciiHexDigitLower) || !ids.Add(op.Id)))
                throw new InvalidDataException("Invalid or duplicate operation metadata.");
            priorProduct=entry.Configuration;
        }
        if(history.LocalHubAccounts is { } accounts)
        {
            if(lastAccounts is null || accounts.Revision!=accountRevision ||
                LocalHubAccounts.SnapshotSha256(accounts)!=lastAccounts.Sha256)
                throw new InvalidDataException("Local accounts publication does not match snapshot.");
            LocalHubAccounts.ValidateSnapshot(accounts,history.Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty);
        }
        else if(lastAccounts is not null) throw new InvalidDataException("Local accounts snapshot missing.");
    }
    public ProductConfiguration Read()=>History().Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty;

    public IReadOnlyList<ConfigurationAuditEntry> ReadRecentChanges() =>
        History().Entries.Reverse().Take(100).Select(entry => new ConfigurationAuditEntry(
            entry.Actor, entry.Reason, entry.At, entry.Configuration.Revision.ToString(System.Globalization.CultureInfo.InvariantCulture))).ToArray();
    public string HistorySha256()
    {
        // A pre-enrolment writer can still hold this lock. Do not attest a snapshot while it is in flight.
        bool ha=RequiresAuthority();
        using var scope = ha ? new HubIdentityDirectory(directory).LockForScopeChange() : null;
        using var existing = Present(lockPath) ? OpenHistoryReadLock() : null;
        if(!ha && RequiresAuthority())throw new ConfigurationAuthorityUnavailableException("HA authority was enabled during history attestation.");
        if(ha)new LocalHubAccounts(directory).EnsureNoStandaloneState();
        var history=History();
        if(ha)ValidateReplicationScope(history);
        return HistoryDigest(history);
    }
    private static void ValidateReplicationScope(ProductConfiguration configuration)
    {
        if(configuration.Transports.Length!=0||configuration.Modules.Length!=0||configuration.PkiProviders.Length!=0)
            throw new InvalidDataException("HA replication does not support transports, modules or PKI providers.");
    }
    private static void ValidateReplicationScope(ConfigurationHistory history)
    {
        foreach(var entry in history.Entries)ValidateReplicationScope(entry.Configuration);
        if (history.LocalHubAccounts is { } snapshot && LocalHubAccounts.HasRadiusAccounts(snapshot))
            throw new InvalidDataException("RADIUS accounts require standalone configuration");
    }
    public ConfigurationHistoryImage ExportForReplication(HaRoleLease lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        if(!RequiresAuthority()||!lease.IsConfigurationFor(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("A live configuration authority for this store is required.");
        return lease.Execute(ReadReplicationImage);
    }

    public ConfigurationHistoryImage ExportRetainedHistory(HaRoleAuthority authority, HaRoleState expectedHolder)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(expectedHolder);
        if (!IsHaManaged(directory) || !authority.MatchesDirectory(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("An enrolled store and its own configuration authority are required.");
        return authority.ExecuteOnColdConfigurationHolder(expectedHolder, ReadReplicationImage);
    }

    private ConfigurationHistoryImage ReadReplicationImage()
    {
        using var scope = new HubIdentityDirectory(directory).LockForScopeChange();
        StorageSecurity.Verify(directory, false);
        StorageSecurity.VerifyFileIfPresent(lockPath);
        if (machineOwned) StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);
        using var exclusive = OpenStoreFile(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileOptions.None);
        new LocalHubAccounts(directory).EnsureNoStandaloneState();
        var history = History();
        ValidateReplicationScope(history);
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(history, Options);
        if (payload.Length > 16777216) throw new InvalidDataException("Configuration history bound exceeded");
        return new ConfigurationHistoryImage(history.Entries.LastOrDefault()?.Configuration.Revision ?? 0,
            Convert.ToHexStringLower(SHA256.HashData(payload)), payload) { ContainsLocalHubAccounts=history.LocalHubAccounts is not null };
    }

    public ConfigurationReplicaResult ConfirmReplica(HaRoleAuthority authority, HaRoleState expectedFollower,
        string expectedLocalSha256, ulong expectedRevision)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(expectedFollower);
        if (!IsHaManaged(directory) || !authority.MatchesDirectory(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("An enrolled store and its own configuration authority are required.");
        if (expectedLocalSha256 is not { Length: 64 } || !expectedLocalSha256.All(char.IsAsciiHexDigitLower))
            throw new InvalidDataException("Invalid replication digest.");
        return authority.ApplyOnFollower(expectedFollower, () =>
        {
            var image = ReadReplicationImage();
            if (image.Sha256 != expectedLocalSha256 || image.Revision != expectedRevision)
                throw new InvalidOperationException("Configuration history conflict.");
            return new ConfigurationReplicaResult(image.Revision, image.Sha256, false);
        });
    }

    public ConfigurationReplicaResult ApplyReplica(HaRoleAuthority authority,HaRoleState expectedFollower,string expectedLocalSha256,ConfigurationHistoryImage incoming)
        => ApplyReplica(authority,expectedFollower,expectedLocalSha256,incoming,false);

    public ConfigurationReplicaResult ApplyReplica(HaRoleAuthority authority,HaRoleState expectedFollower,string expectedLocalSha256,ConfigurationHistoryImage incoming,bool allowLocalHubAccounts)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(expectedFollower);
        ArgumentNullException.ThrowIfNull(incoming);
        if(!IsHaManaged(directory)||!authority.MatchesDirectory(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("An enrolled store and its own configuration authority are required.");
        if(expectedLocalSha256 is not { Length:64 }||expectedLocalSha256.Any(c=>!char.IsAsciiHexDigitLower(c)) ||
           incoming.Sha256 is not { Length:64 }||incoming.Sha256.Any(c=>!char.IsAsciiHexDigitLower(c)) ||
           incoming.Payload is not { Length:>0 and <=16777216 })
            throw new InvalidDataException("Invalid replication image or digest.");
        byte[] payload=(byte[])incoming.Payload.Clone();
        if(Convert.ToHexStringLower(SHA256.HashData(payload))!=incoming.Sha256)
            throw new InvalidDataException("Replication image digest mismatch.");
        using var doc=JsonDocument.Parse(payload);Unique(doc.RootElement);
        var replica=doc.Deserialize<ConfigurationHistory>(Options)??throw new InvalidDataException("Invalid replication history.");
        ValidateHistory(replica,doc.RootElement);
        if(replica.LocalHubAccounts is not null && !allowLocalHubAccounts)
            throw new InvalidDataException("Replication of local accounts requires explicit authorization.");
        ValidateReplicationScope(replica);
        ulong revision=replica.Entries.LastOrDefault()?.Configuration.Revision??0;
        if(revision!=incoming.Revision||!payload.AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(replica,Options)))
            throw new InvalidDataException("Noncanonical replication history or revision mismatch.");
        return authority.ApplyOnFollower(expectedFollower,()=>
        {
            var identities=new HubIdentityDirectory(directory);
            using var identityScopeLock=identities.LockForScopeChange();
            StorageSecurity.Verify(directory,false);StorageSecurity.VerifyFileIfPresent(lockPath);
            if(machineOwned){StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);}
            using var exclusive=OpenStoreFile(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileOptions.None);
            var accounts=new LocalHubAccounts(directory);
            accounts.EnsureNoStandaloneState();
            var local=History();
            ValidateReplicationScope(local);
            byte[] localBytes=JsonSerializer.SerializeToUtf8Bytes(local,Options);
            string localHash=Convert.ToHexStringLower(SHA256.HashData(localBytes));
            if(localHash!=expectedLocalSha256)throw new InvalidOperationException("Configuration history conflict.");
            if(replica.Entries.Length<local.Entries.Length)throw new InvalidOperationException("Configuration history regression.");
            for(int i=0;i<local.Entries.Length;i++)
                if(!JsonSerializer.SerializeToUtf8Bytes(local.Entries[i],Options).AsSpan().SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(replica.Entries[i],Options)))
                    throw new InvalidOperationException("Configuration history divergence.");
            if(replica.Entries.Length==local.Entries.Length)
            {
                if(!localBytes.AsSpan().SequenceEqual(payload))throw new InvalidOperationException("Configuration history divergence.");
                return new ConfigurationReplicaResult(revision,incoming.Sha256,false);
            }
            if(local.LocalHubAccounts is { } localAccounts)
            {
                var prefixPublication=replica.Entries.Take(local.Entries.Length).LastOrDefault(e=>e.LocalHubAccounts is not null)?.LocalHubAccounts;
                if(prefixPublication is null || prefixPublication.Revision!=localAccounts.Revision ||
                    prefixPublication.Sha256!=LocalHubAccounts.SnapshotSha256(localAccounts))
                    throw new InvalidOperationException("Local accounts history divergence.");
            }
            var current=local.Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty;
            var snapshot=identities.Read();
            var activeAccounts=local.LocalHubAccounts;
            foreach(var entry in replica.Entries.Skip(local.Entries.Length))
            {
                var next=entry.Configuration;
                if(entry.LocalHubAccounts is not null) activeAccounts=null;
                if(activeAccounts is not null)LocalHubAccounts.ValidateSnapshot(activeAccounts,next);
                if(current.TrustAnchors.Any(anchor=>!next.TrustAnchors.Contains(anchor)))
                    throw new InvalidDataException("Established trust cannot be removed or replaced.");
                HubIdentityDirectory.Validate(snapshot,next);
                current=next;
            }
            PublishHistory(payload);
            return new ConfigurationReplicaResult(revision,incoming.Sha256,true);
        });
    }
    private void PublishHistory(byte[] payload)
    {
        var temporary=Path.Combine(directory,"configuration-"+Guid.NewGuid().ToString("N")+".tmp");
        bool created=false;
        try
        {
            using(var file=OpenPrivateFile(temporary))
            {
                created=true;
                file.Write(payload);
                file.Flush(true);
            }
            StorageSecurity.Verify(temporary,true);
            if(OperatingSystem.IsWindows())
            {
                const int replaceExisting=1,writeThrough=8;
                if(!MoveHistory(temporary,path,replaceExisting|writeThrough))
                    throw new IOException("Unable to publish the configuration history durably.",new Win32Exception(Marshal.GetLastWin32Error()));
            }
            else File.Move(temporary,path,true);
            created=false;
        }
        finally
        {
            if(created)
            {
                try { File.Delete(temporary); }
                catch(Exception e) when(e is IOException or UnauthorizedAccessException) { }
            }
        }
    }
    [DllImport("kernel32.dll",EntryPoint="MoveFileExW",SetLastError=true,CharSet=CharSet.Unicode)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveHistory(string source,string destination,int flags);
    private FileStream OpenHistoryReadLock()
    {
        StorageSecurity.Verify(lockPath,false);
        if(machineOwned)StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);
        return OpenStoreFile(lockPath,FileMode.Open,FileAccess.ReadWrite,FileOptions.None);
    }
    public ProductConfiguration ReadRevision(ulong revision)=>revision==0?ProductConfiguration.Empty:History().Entries.SingleOrDefault(x=>x.Configuration.Revision==revision)?.Configuration??throw new InvalidDataException("Unknown configuration revision");
    // Explicit downgrade preparation: export the SAME revision history without
    // presentation-only fields. Never rewind trust, identities or replay journals.
    public object ExportLegacyHistory(ulong expected,string actor,string reason)
    {
        if(string.IsNullOrWhiteSpace(actor)||actor.Length>256||string.IsNullOrWhiteSpace(reason)||reason.Length>1024)throw new InvalidDataException("Explicit administrator and audit reason required");
        using var scope=new HubIdentityDirectory(directory).LockForScopeChange();
        StorageSecurity.Verify(directory,false);StorageSecurity.VerifyFileIfPresent(lockPath);
        if(machineOwned){StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);}
        using var exclusive=OpenStoreFile(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileOptions.None);
        if(RequiresAuthority())new LocalHubAccounts(directory).EnsureNoStandaloneState();
        var history=History();
        ulong revision=history.Entries.LastOrDefault()?.Configuration.Revision??0;
        if(revision!=expected)throw new InvalidOperationException("Configuration revision conflict");
        if(history.LocalHubAccounts is not null || history.Entries.Any(entry=>entry.LocalHubAccounts is not null))
            throw new InvalidOperationException("Legacy export cannot preserve local accounts.");
        if(history.Entries.Any(entry=>entry.Operation is not null))
            throw new InvalidOperationException("Legacy export cannot preserve HA mutation receipts.");
        if(history.Entries.Any(entry=>entry.Configuration.Hubs.Any(h=>h.Layer=="client_selected")||entry.Configuration.Transports.Any(t=>t.PkiProviderId is null)))
            throw new InvalidOperationException("Legacy export cannot preserve client-selected layers or optional PKI semantics");
        var legacy=new ConfigurationHistory(history.Entries.Select(entry=>entry with { Configuration=entry.Configuration with {
            Hubs=entry.Configuration.Hubs.Select(x=>x with { Name=null }).ToArray(),
            AddressPools=entry.Configuration.AddressPools.Select(x=>x with { Name=null }).ToArray(),
            Acl=entry.Configuration.Acl.Select(x=>x with { Description=null }).ToArray(),
            Transports=entry.Configuration.Transports.Select(x=>x with { Name=null }).ToArray()
        }}).ToArray());
        byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(legacy,Options);
        string folderName="legacy-export-r"+revision+"-"+Guid.NewGuid().ToString("N");
        string exportDirectory=Path.Combine(directory,folderName);
        StorageSecurity.EnsurePrivateDirectory(exportDirectory,machineOwned);
        string export=Path.Combine(exportDirectory,"configuration-history.json");
        using(var file=OpenPrivateFile(export+".pending")){file.Write(bytes);file.Flush(true);}
        StorageSecurity.Verify(export+".pending",true);
        string hash=Convert.ToHexStringLower(SHA256.HashData(bytes));
        var receipt=new { actor,reason,at=DateTimeOffset.UtcNow,revision,fileName=folderName+"/configuration-history.json",receiptName=folderName+"/READY.json",sha256=hash,presentationFieldsRemoved=true,automaticRestore=false };
        byte[] audit=JsonSerializer.SerializeToUtf8Bytes(receipt,Options);
        string marker=Path.Combine(exportDirectory,"READY.json");
        using(var file=OpenPrivateFile(marker+".pending")){file.Write(audit);file.Flush(true);}
        StorageSecurity.Verify(marker+".pending",true);
        // READY is published last. An export without it is incomplete and unusable.
        File.Move(export+".pending",export);
        File.Move(marker+".pending",marker);
        StorageSecurity.Verify(export,true);StorageSecurity.Verify(marker,true);
        return receipt;
    }
    internal void RecordModuleInspection(ulong expected,string actor,string reason,string inspectionId,string manifestSha256,string stage,string outcome,string? id,string? version,bool cleanupRequired)
    {
        StorageSecurity.Verify(directory,false);StorageSecurity.VerifyFileIfPresent(lockPath);
        if(machineOwned)StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);
        using var exclusive=OpenStoreFile(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileOptions.None);
        ulong observedRevision=History().Entries.LastOrDefault()?.Configuration.Revision??0;
        if(stage=="intent"&&observedRevision!=expected)throw new InvalidOperationException("Configuration revision conflict");
        if(stage is not("intent" or "result")||!Guid.TryParseExact(inspectionId,"N",out _)||manifestSha256.Length!=64||!manifestSha256.All(Uri.IsHexDigit))throw new InvalidDataException("Invalid inspection audit");
        byte[] audit=JsonSerializer.SerializeToUtf8Bytes(new { actor,reason,at=DateTimeOffset.UtcNow,revision=expected,observedRevision,inspectionId,manifestSha256,stage,outcome,moduleId=id,version,cleanupRequired,action="inspect_verified_module",activationPerformed=false,configurationCreated=false },Options);
        string fileName=Path.Combine(directory,"module-inspection-"+inspectionId+"-"+stage+".json");
        using(var file=OpenPrivateFile(fileName+".pending")){file.Write(audit);file.Flush(true);}
        StorageSecurity.Verify(fileName+".pending",true);File.Move(fileName+".pending",fileName);
    }
    private FileStream OpenPrivateFile(string filePath)
    {
        if(OperatingSystem.IsWindows())
        {
            FileSecurity acl;
            if(machineOwned)acl=StorageSecurity.CreateMachineCredentialSecurity();
            else
            {
                using var identity=WindowsIdentity.GetCurrent();
                var current=identity.User??throw new InvalidDataException("Storage owner unavailable");
                acl=new FileSecurity();acl.SetOwner(current);acl.SetAccessRuleProtection(true,false);
                foreach(var sid in new[]{current,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,AccessControlType.Allow));
            }
            return new FileInfo(filePath).Create(FileMode.CreateNew,FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,acl);
        }
        return new FileStream(filePath,new FileStreamOptions { Mode=FileMode.CreateNew,Access=FileAccess.Write,Share=FileShare.None,Options=FileOptions.WriteThrough,UnixCreateMode=UnixFileMode.UserRead|UnixFileMode.UserWrite });
    }
    public ProductConfiguration Commit(ProductConfiguration next,ulong expected,string actor,string reason)
    {
        if(!RequiresAuthority())return CommitCore(next,expected,actor,reason,haAuthorized:false).Configuration;
        HaRoleLease? lease;
        try { lease=configurationLease?.Invoke(); }
        catch(Exception error) when(error is InvalidOperationException or IOException or UnauthorizedAccessException or InvalidDataException)
        { throw new ConfigurationAuthorityUnavailableException("Configuration authority is unavailable.",error); }
        if(lease is null||!lease.IsConfigurationFor(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("A live configuration authority for this store is required.");
        return ExecuteCommit(lease,()=>CommitCore(next,expected,actor,reason,haAuthorized:true)).Configuration;
    }
    public ConfigurationMutationResult CommitHaMutation(HaRoleLease lease,Guid operationId,ulong expected,string actor,string reason,ProductConfiguration? next,ulong? rollbackRevision)
    {
        ArgumentNullException.ThrowIfNull(lease);
        if(operationId==Guid.Empty || (next is null)==(rollbackRevision is null))throw new InvalidDataException("A nonempty operation ID and exactly one mutation are required.");
        if(!RequiresAuthority()||!lease.IsConfigurationFor(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("A live configuration authority for this store is required.");
        return ExecuteCommit(lease,()=>CommitCore(next,expected,actor,reason,true,operationId,rollbackRevision));
    }
    private static ConfigurationMutationResult ExecuteCommit(HaRoleLease lease,Func<ConfigurationMutationResult> commit)
    {
        bool entered=false;
        try { return lease.Execute(()=>{entered=true;return commit();}); }
        catch(Exception error) when(!entered && error is InvalidOperationException or IOException or UnauthorizedAccessException or InvalidDataException)
        { throw new ConfigurationAuthorityUnavailableException("Configuration authority is unavailable.",error); }
    }
    private static string MutationFingerprint(ulong expected,string actor,string reason,ProductConfiguration? next,ulong? rollbackRevision)
    {
        var value=next is null
            ? JsonSerializer.SerializeToElement(new { expected, type="rollback", rollbackRevision, actor, reason },Options)
            : JsonSerializer.SerializeToElement(new { expected, type="put", body=next with { Revision=checked(expected+1) }, actor, reason },Options);
        using var stream=new MemoryStream();
        using(var writer=new Utf8JsonWriter(stream)) WriteCanonical(writer,value);
        return Convert.ToHexStringLower(SHA256.HashData(stream.ToArray()));
    }
    private static void WriteCanonical(Utf8JsonWriter writer,JsonElement value)
    {
        switch(value.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach(var property in value.EnumerateObject().OrderBy(p=>p.Name,StringComparer.Ordinal))
                { writer.WritePropertyName(property.Name);WriteCanonical(writer,property.Value); }
                writer.WriteEndObject();break;
            case JsonValueKind.Array:
                writer.WriteStartArray();foreach(var item in value.EnumerateArray())WriteCanonical(writer,item);writer.WriteEndArray();break;
            default:value.WriteTo(writer);break;
        }
    }
    private ConfigurationMutationResult CommitCore(ProductConfiguration? next,ulong expected,string actor,string reason,bool haAuthorized,Guid? operationId=null,ulong? rollbackRevision=null)
    {
        if(string.IsNullOrWhiteSpace(actor)||actor.Length>256||string.IsNullOrWhiteSpace(reason)||reason.Length>1024)throw new InvalidDataException("Explicit administrator and audit reason required");
        var identities=new HubIdentityDirectory(directory);
        using var identityScopeLock=identities.LockForScopeChange();
        StorageSecurity.Verify(directory,false);StorageSecurity.VerifyFileIfPresent(lockPath);
        if(machineOwned){StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);StorageSecurity.RequireCommonMachineFileOwnerIfPresent(path);}
        using var exclusive=OpenStoreFile(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileOptions.None);
        if(!haAuthorized&&RequiresAuthority())
            throw new ConfigurationAuthorityUnavailableException("Configuration authority was enabled before the write.");
        if(haAuthorized)new LocalHubAccounts(directory).EnsureNoStandaloneState();
        var history=History();var current=history.Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty;
        if(haAuthorized)ValidateReplicationScope(history);
        ConfigurationOperation? operation=null;
        if(operationId is { } id)
        {
            string fingerprint=MutationFingerprint(expected,actor,reason,next,rollbackRevision);
            var prior=history.Entries.SingleOrDefault(e=>e.Operation?.Id==id);
            if(prior is not null)
            {
                if(prior.Operation!.Sha256!=fingerprint)throw new InvalidOperationException("Operation ID conflict.");
                return new(prior.Configuration,false);
            }
            operation=new(id,fingerprint);
        }
        if(current.Revision!=expected)throw new InvalidOperationException("Configuration revision conflict");
        if(rollbackRevision is { } revision)
            next=revision==0?ProductConfiguration.Empty:history.Entries.SingleOrDefault(e=>e.Configuration.Revision==revision)?.Configuration??throw new InvalidDataException("Unknown configuration revision");
        ArgumentNullException.ThrowIfNull(next);
        if(current.TrustAnchors.Any(anchor=>!next.TrustAnchors.Contains(anchor)))throw new InvalidDataException("Established trust cannot be removed/replaced by ordinary configuration rollback; an explicit trust-transition provider is required");
        next=next with{Revision=checked(expected+1)};ProductConfiguration.Validate(next);
        if(haAuthorized)ValidateReplicationScope(next);
        HubIdentityDirectory.Validate(identities.Read(),next);
        if(haAuthorized)
        {
            if(history.LocalHubAccounts is { } accountSnapshot)LocalHubAccounts.ValidateSnapshot(accountSnapshot,next);
        }
        else
        {
            if(history.LocalHubAccounts is not null)throw new InvalidOperationException("HA local accounts require configuration authority.");
            new LocalHubAccounts(directory).ValidateScopes(next);
            var radius = new RadiusHubSettingsStore(directory);
            var retainedHubs = next.Hubs.Select(hub => (hub.OrganizationId, hub.Id)).ToHashSet();
            if (current.Hubs.Any(hub => !retainedHubs.Contains((hub.OrganizationId, hub.Id)) &&
                radius.Read(hub.OrganizationId, hub.Id)?.Settings is not null))
                throw new InvalidDataException("Remove the RADIUS provider before removing its hub");
        }
        var updated=new ConfigurationHistory([..history.Entries,new(actor,reason,DateTimeOffset.UtcNow,next,operation)]) { LocalHubAccounts=history.LocalHubAccounts };
        byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(updated,Options);if(bytes.Length>16777216)throw new InvalidDataException("Configuration history bound exceeded");
        if(haAuthorized)PublishHistory(bytes);
        else
        {
            string temporary=Path.Combine(directory,"configuration-"+Guid.NewGuid().ToString("N")+".tmp");
            using(var file=OpenStoreFile(temporary,FileMode.CreateNew,FileAccess.Write,FileOptions.WriteThrough)){file.Write(bytes);file.Flush(true);}
            File.Move(temporary,path,true);
        }
        return new(next,true);
    }
    internal LocalHubAccounts.Snapshot ReadReplicatedLocalAccounts()
    {
        using var scope=new HubIdentityDirectory(directory).LockForScopeChange();
        using var exclusive=OpenHistoryReadLockOrCreate();
        new LocalHubAccounts(directory).EnsureNoStandaloneState();
        return History().LocalHubAccounts ?? new LocalHubAccounts.Snapshot(1,0,[]);
    }

    private FileStream OpenHistoryReadLockOrCreate()
    {
        StorageSecurity.Verify(directory,false);StorageSecurity.VerifyFileIfPresent(lockPath);
        if(machineOwned)StorageSecurity.RequireCommonMachineFileOwnerIfPresent(lockPath);
        return OpenStoreFile(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileOptions.None);
    }

    private void RequireLease(HaRoleLease lease)
    {
        ArgumentNullException.ThrowIfNull(lease);
        if(!RequiresAuthority() || !lease.IsConfigurationFor(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("A live configuration authority for this store is required.");
    }

    private static string HistoryDigest(ConfigurationHistory history) =>
        Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(history,Options)));

    private static void ValidateMigrationPlan(LocalAccountMigrationPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if(plan.AccountRevision==0 || plan.ConfigurationSha256 is not { Length:64 } ||
           !plan.ConfigurationSha256.All(char.IsAsciiHexDigitLower) || plan.AccountSha256 is not { Length:64 } ||
           !plan.AccountSha256.All(char.IsAsciiHexDigitLower))
            throw new InvalidDataException("Invalid standalone account migration plan.");
    }

    private LocalAccountMigrationPlan ReviewMigrationLocked(ConfigurationHistory history,LocalHubAccounts accounts)
    {
        ValidateReplicationScope(history);
        if(history.LocalHubAccounts is not null || history.Entries.Any(e=>e.LocalHubAccounts is not null))
            throw new InvalidOperationException("Local accounts have already been published.");
        var source=accounts.ReadStandaloneMigrationSource();
        var archive=accounts.ReadStandaloneMigrationArchive();
        if(source is null || archive is not null || source.Revision==0)
            throw new InvalidOperationException("Exactly one standalone source and no archive are required.");
        var product=history.Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty;
        LocalHubAccounts.ValidateSnapshot(source,product);
        if (LocalHubAccounts.HasRadiusAccounts(source))
            throw new InvalidDataException("RADIUS accounts cannot be migrated to HA");
        HubIdentityDirectory.Validate(new HubIdentityDirectory(directory).Read(),product);
        return new(product.Revision,HistoryDigest(history),source.Revision,LocalHubAccounts.SnapshotSha256(source));
    }

    private static (LocalAccountMigrationPlan Plan,ulong CommittedRevision)? PublishedStandaloneMigration(ConfigurationHistory history)
    {
        int index=Array.FindIndex(history.Entries,e=>e.LocalHubAccounts?.ImportedStandalone==true);
        if(index<0)return null;
        var imported=history.Entries[index];
        var publication=imported.LocalHubAccounts!;
        var prefix=new ConfigurationHistory(history.Entries.Take(index).ToArray());
        var plan=new LocalAccountMigrationPlan(imported.Configuration.Revision-1,HistoryDigest(prefix),publication.Revision,publication.Sha256);
        return (plan,imported.Configuration.Revision);
    }

    private static bool CheckRetainedStandaloneAccounts(LocalHubAccounts accounts,LocalAccountMigrationPlan plan)
    {
        var source=accounts.ReadStandaloneMigrationSource();
        var archive=accounts.ReadStandaloneMigrationArchive();
        if((source is null)==(archive is null))
            throw new InvalidOperationException("Exactly one standalone migration source or archive is required.");
        var retained=(source??archive)!;
        if(retained.Revision!=plan.AccountRevision || LocalHubAccounts.SnapshotSha256(retained)!=plan.AccountSha256)
            throw new InvalidOperationException("Standalone migration archive does not match the plan.");
        return source is not null;
    }

    public LocalAccountMigrationPlan ReviewStandaloneLocalAccounts()
    {
        if(!RequiresAuthority())throw new ConfigurationAuthorityUnavailableException("An HA-managed store is required.");
        using var scope=new HubIdentityDirectory(directory).LockForScopeChange();
        using var exclusive=OpenHistoryReadLockOrCreate();
        var history=History();
        var accounts=new LocalHubAccounts(directory);
        if(PublishedStandaloneMigration(history) is not { } published)return ReviewMigrationLocked(history,accounts);
        ValidateReplicationScope(history);
        CheckRetainedStandaloneAccounts(accounts,published.Plan);
        return published.Plan;
    }

    public LocalAccountMigrationResult ImportStandaloneLocalAccounts(HaRoleLease lease,LocalAccountMigrationPlan plan,string actor,string reason)
    {
        RequireLease(lease);
        ValidateMigrationPlan(plan);
        if(string.IsNullOrWhiteSpace(actor)||actor.Length>256||actor.Any(char.IsControl) ||
           string.IsNullOrWhiteSpace(reason)||reason.Length>1024||reason.Any(char.IsControl))
            throw new InvalidDataException("Administrator and change reason required.");
        return lease.Execute(()=>
        {
            using var scope=new HubIdentityDirectory(directory).LockForScopeChange();
            using var exclusive=OpenHistoryReadLockOrCreate();
            var history=History();
            var accounts=new LocalHubAccounts(directory);
            if(ReviewMigrationLocked(history,accounts)!=plan)throw new InvalidOperationException("Standalone migration plan conflict.");
            var source=accounts.ReadStandaloneMigrationSource()??throw new InvalidOperationException("Standalone source disappeared.");
            if(source.Revision!=plan.AccountRevision || LocalHubAccounts.SnapshotSha256(source)!=plan.AccountSha256)
                throw new InvalidOperationException("Standalone source changed.");
            var product=(history.Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty) with { Revision=checked(plan.ConfigurationRevision+1) };
            var publication=new LocalAccountsPublication(source.Revision,plan.AccountSha256,true);
            var updated=new ConfigurationHistory([..history.Entries,new(actor,reason,DateTimeOffset.UtcNow,product,null,publication)]) { LocalHubAccounts=source };
            byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(updated,Options);
            try
            {
                if(bytes.Length>16777216)throw new InvalidDataException("Configuration history bound exceeded.");
                PublishHistory(bytes);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
            accounts.ArchiveStandaloneMigrationSource(plan.AccountSha256);
            return new LocalAccountMigrationResult(product.Revision,source.Revision,false);
        });
    }

    public LocalAccountMigrationResult? CompleteStandaloneLocalAccountArchive(HaRoleAuthority authority,HaRoleState holder,LocalAccountMigrationPlan plan)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(holder);
        ValidateMigrationPlan(plan);
        if(!IsHaManaged(directory)||!authority.MatchesDirectory(AuthorityDirectory(directory)))
            throw new ConfigurationAuthorityUnavailableException("An enrolled store and its own configuration authority are required.");
        return authority.ExecuteOnColdConfigurationHolder(holder,()=>
        {
            using var scope=new HubIdentityDirectory(directory).LockForScopeChange();
            using var exclusive=OpenHistoryReadLockOrCreate();
            var history=History();
            ValidateReplicationScope(history);
            if(PublishedStandaloneMigration(history) is not { } published)return null;
            if(published.Plan!=plan)
                throw new InvalidOperationException("Published standalone migration does not match the plan.");
            var accounts=new LocalHubAccounts(directory);
            if(CheckRetainedStandaloneAccounts(accounts,plan))accounts.ArchiveStandaloneMigrationSource(plan.AccountSha256);
            return new LocalAccountMigrationResult(published.CommittedRevision,plan.AccountRevision,true);
        });
    }

    public sealed record LocalAuthorizationCheck(string HubId, string SubjectId, int Layer, string SessionEpoch);

    // Evaluate all entries against one current snapshot under the same locks as writers.
    // The caller supplies token validation so it is repeated inside the authority window.
    public bool[] CheckLocalAuthorizations(string org, LocalAuthorizationCheck[] checks,
        HaRoleLease? lease, Func<bool> authenticate)
    {
        ArgumentNullException.ThrowIfNull(authenticate);
        bool[] Evaluate(bool ha)
        {
            using var scope = new HubIdentityDirectory(directory).LockForScopeChange();
            using var exclusive = OpenHistoryReadLockOrCreate();
            if (ha != RequiresAuthority()) throw new ConfigurationAuthorityUnavailableException("Authority changed during authorization.");
            var accounts = new LocalHubAccounts(directory);
            var history = History();
            LocalHubAccounts.Snapshot snapshot;
            if (ha)
            {
                accounts.EnsureNoStandaloneState();
                ValidateReplicationScope(history);
                snapshot = history.LocalHubAccounts ?? new LocalHubAccounts.Snapshot(1, 0, []);
            }
            else snapshot = accounts.ReadStandaloneSnapshot();
            var configuration = history.Entries.LastOrDefault()?.Configuration ?? ProductConfiguration.Empty;
            bool organizationExists = configuration.Organizations.Any(item => item.Id == org);
            var radius = new RadiusHubSettingsStore(directory);
            var providerRevisions = new Dictionary<string, ulong?>(StringComparer.Ordinal);
            ulong? RadiusRevision(string hub)
            {
                if (ha) return null;
                if (providerRevisions.TryGetValue(hub, out ulong? existing)) return existing;
                var configured = radius.Read(org, hub);
                ulong? revision = configured?.Settings is null ? null : configured.Revision;
                providerRevisions.Add(hub, revision);
                return revision;
            }
            var result = checks.Select(check => organizationExists &&
                configuration.Hubs.Any(hub => hub.OrganizationId == org && hub.Id == check.HubId) &&
                LocalHubAccounts.AllowsSubject(snapshot, org, check.HubId, check.SubjectId, check.Layer, check.SessionEpoch,
                    () => RadiusRevision(check.HubId))).ToArray();
            if (ha != RequiresAuthority() || !authenticate())
                throw new ConfigurationAuthorityUnavailableException("Authorization unavailable.");
            return result;
        }
        if (RequiresAuthority())
        {
            if (lease is null) throw new ConfigurationAuthorityUnavailableException("Configuration authority is unavailable.");
            RequireLease(lease);
            return lease.Execute(() => Evaluate(true));
        }
        return Evaluate(false);
    }

    public LocalHubAccountsView CommitHaLocalAccounts(HaRoleLease lease,string org,string hub,LocalHubAccountChange input,ulong expected,string actor,string reason)
    {
        RequireLease(lease);
        if(string.IsNullOrWhiteSpace(actor)||actor.Length>256||actor.Any(char.IsControl)||
            string.IsNullOrWhiteSpace(reason)||reason.Length>1024||reason.Any(char.IsControl))
            throw new InvalidDataException("Administrator and change reason required.");
        return lease.Execute(()=>
        {
            using var scope=new HubIdentityDirectory(directory).LockForScopeChange();
            using var exclusive=OpenHistoryReadLockOrCreate();
            var accounts=new LocalHubAccounts(directory);
            accounts.EnsureNoStandaloneState();
            var history=History();ValidateReplicationScope(history);
            var product=history.Entries.LastOrDefault()?.Configuration??ProductConfiguration.Empty;
            var current=history.LocalHubAccounts??new LocalHubAccounts.Snapshot(1,0,[]);
            var next=accounts.BuildChange(current,org,hub,input,expected,product,allowRadius:false);
            if(next.Revision!=checked(current.Revision+1))throw new InvalidDataException("Invalid local accounts revision.");
            LocalHubAccounts.ValidateSnapshot(next,product);
            var updatedProduct=product with { Revision=checked(product.Revision+1) };
            var publication=new LocalAccountsPublication(next.Revision,LocalHubAccounts.SnapshotSha256(next));
            var updated=new ConfigurationHistory([..history.Entries,new(actor,reason,DateTimeOffset.UtcNow,updatedProduct,null,publication)]) { LocalHubAccounts=next };
            byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(updated,Options);
            if(bytes.Length>16777216)throw new InvalidDataException("Configuration history bound exceeded.");
            PublishHistory(bytes);
            return LocalHubAccounts.View(next,org,hub);
        });
    }

    public string? VerifyHaLocalAccount(HaRoleLease lease,string org,string hub,string username,string password,string mode)
        => VerifyHaLocalSession(lease, org, hub, username, password, mode)?.SubjectId;

    public LocalHubAccounts.Authentication? VerifyHaLocalSession(HaRoleLease lease,string org,string hub,string username,string password,string mode,
        string? verifiedClientCertificateSha256 = null)
    {
        RequireLease(lease);
        var snapshot=lease.Execute(ReadReplicatedLocalAccounts);
        var subject=LocalHubAccounts.VerifySessionSnapshot(snapshot,org,hub,username,password,mode,verifiedClientCertificateSha256);
        return lease.Execute(()=>
        {
            var current=ReadReplicatedLocalAccounts();
            if(current.Revision!=snapshot.Revision || LocalHubAccounts.SnapshotSha256(current)!=LocalHubAccounts.SnapshotSha256(snapshot))
                throw new InvalidOperationException("Local account revision changed during authentication.");
            return subject;
        });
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
