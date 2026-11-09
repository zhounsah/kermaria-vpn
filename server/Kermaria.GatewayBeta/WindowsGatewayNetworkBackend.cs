using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kermaria.GatewayBeta;

/// <summary>
/// Réservation réseau Windows d'un pair. Prepare doit suivre la validation des grants et certificats.
/// L'appelant ferme les pompes avant Dispose et conserve Wintun ouvert jusqu'à son retour.
/// Déployer GatewayNetwork.ps1 à côté du binaire, sous ACL administrateurs/SYSTEM ; aucune dérogation
/// à la stratégie de signature PowerShell. Une quarantaine exige une investigation explicite.
/// </summary>
public sealed class WindowsGatewayNetworkBackend : IDisposable
{
    private static readonly object Gate = new();
    private static Lease? active;
    private readonly Lease lease;
    private readonly Request request;
    private bool disposed;
    public bool IsQuarantined { get { lock (Gate) return lease.Quarantined; } }

    private WindowsGatewayNetworkBackend(Lease lease, Request request) { this.lease = lease; this.request = request; }

    public static WindowsGatewayNetworkBackend Prepare(uint interfaceIndex, Guid interfaceGuid,
        string localGatewayIp, string peerClientIp, string poolPrefix, string natName, string ownerDirectory)
    {
        Validate(interfaceIndex, interfaceGuid, localGatewayIp, peerClientIp, poolPrefix, natName, ownerDirectory);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Backend réseau Windows requis");
        lock (Gate)
        {
            string script = Path.Combine(AppContext.BaseDirectory, "GatewayNetwork.ps1");
            RequireProtectedPath(ownerDirectory, directory: true);
            RequireProtectedPath(script, directory: false);
            if (active is not null && (active.Quarantined || active.Root != ownerDirectory || active.Nat != natName || active.Pool != poolPrefix))
                throw new InvalidOperationException("Un seul propriétaire NAT/pool actif par processus ; quarantaine éventuelle");
            Lease current = active ?? Acquire(ownerDirectory, natName, poolPrefix);
            active = current;
            var request = new Request("Prepare", interfaceIndex, interfaceGuid.ToString("D"), localGatewayIp,
                peerClientIp, poolPrefix, natName, ownerDirectory, current.OwnerHash);
            try
            {
                var result = Execute(script, request);
                if (result.Status != "Ready") throw new InvalidDataException("Préparation native non confirmée");
                current.Peers++;
                return new(current, request);
            }
            catch
            {
                Quarantine(current);
                if (current.Peers == 0) { current.Stream.Dispose(); current.GlobalLease.Release(); current.GlobalLease.Dispose(); active = null; }
                throw;
            }
        }
    }

    public void Dispose()
    {
        lock (Gate)
        {
            if (disposed) return;
            if (lease.Quarantined || !ReferenceEquals(active, lease))
                throw new InvalidOperationException("Quarantine : nettoyage automatique interdit");
            try
            {
                RequireProtectedPath(lease.Root, directory: true);
                string script = Path.Combine(AppContext.BaseDirectory, "GatewayNetwork.ps1");
                RequireProtectedPath(script, directory: false);
                var result = Execute(script, request with { Action = "Cleanup" });
                if (result.Status != (lease.Peers == 1 ? "Clean" : "Ready")) throw new InvalidDataException("Nettoyage natif non confirmé");
                lease.Peers--;
                if (lease.Peers == 0)
                {
                    // Le fichier exact existe encore : aucun autre processus ne peut acquérir CreateNew.
                    using (var input=new FileStream(lease.Path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite))
                    using (var reader=new StreamReader(input,Encoding.ASCII))
                        if(reader.ReadToEnd()!=lease.OwnerHash)throw new InvalidDataException("Bail remplacé");
                    lease.Stream.Dispose();
                    File.Delete(lease.Path);
                    lease.GlobalLease.Release(); lease.GlobalLease.Dispose();
                    active = null;
                }
                disposed = true;
            }
            catch { Quarantine(lease); throw; }
        }
    }

    internal static void Validate(uint index, Guid guid, string gateway, string client, string pool, string nat, string root)
    {
        if (index == 0 || guid == Guid.Empty || guid == Guid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffff") ||
            nat is null || !Regex.IsMatch(nat, "\\AKermariaGateway[A-Za-z0-9_-]{1,63}\\z", RegexOptions.CultureInvariant))
            throw new ArgumentException("Identité d'interface ou de NAT invalide");
        static uint Ip(string text)
        {
            if (!IPAddress.TryParse(text, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != text)
                throw new ArgumentException("IPv4 canonique requise");
            return System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        }
        if (pool is null || !IPNetwork.TryParse(pool, out var prefix) || prefix.BaseAddress.AddressFamily != AddressFamily.InterNetwork ||
            prefix.ToString() != pool || prefix.PrefixLength is < 8 or > 30) throw new ArgumentException("Pool privé canonique requis");
        uint first = Ip(prefix.BaseAddress.ToString());
        ulong last = first + ((1UL << (32 - prefix.PrefixLength)) - 1);
        if (!((first >= 0x0a000000 && last <= 0x0affffff) || (first >= 0xac100000 && last <= 0xac1fffff) ||
            (first >= 0xc0a80000 && last <= 0xc0a8ffff))) throw new ArgumentException("Pool entièrement RFC1918 requis");
        uint g = Ip(gateway), c = Ip(client);
        if (g == c || g / 4 != c / 4 || (g & 3) is 0 or 3 || (c & 3) is 0 or 3 ||
            g < first || g > last || c < first || c > last) throw new ArgumentException("Paire distincte /30 dans le pool requise");
        if (string.IsNullOrWhiteSpace(root) || root.StartsWith(@"\\", StringComparison.Ordinal) ||
            !Path.IsPathFullyQualified(root) || root != Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) ||
            root.IndexOf(':', 2) >= 0 || root.Any(char.IsControl)) throw new ArgumentException("Répertoire local absolu canonique requis");
    }

    private static Lease Acquire(string root, string nat, string pool)
    {
        if (File.Exists(Path.Combine(root, "gateway-quarantine.json"))) throw new InvalidOperationException("Quarantine persistante");
        var globalLease = new Semaphore(1, 1, @"Global\KermariaVpnGatewayBeta.Network");
        if (!globalLease.WaitOne(0)) { globalLease.Dispose(); throw new InvalidOperationException("Propriétaire réseau déjà actif sur Windows"); }
        string path = Path.Combine(root, "gateway.lease");
        FileStream? stream = null;
        try
        {
            stream = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, 4096, FileOptions.WriteThrough);
            string ownerHash = Convert.ToHexString(SHA256.HashData(RandomNumberGenerator.GetBytes(32)));
            stream.Write(Encoding.ASCII.GetBytes(ownerHash)); stream.Flush(flushToDisk: true);
            return new Lease(root, nat, pool, path, ownerHash, stream, globalLease);
        }
        catch { stream?.Dispose(); globalLease.Release(); globalLease.Dispose(); throw; } // Bail conservé s'il a été créé.
    }

    private static NativeResult Execute(string script, Request request)
    {
        // Le handle interdit le remplacement de la source pendant l'exécution.
        using var scriptPin = new FileStream(script, FileMode.Open, FileAccess.Read, FileShare.Read);
        string requestPath=Path.Combine(request.OwnerDirectory,".request-"+Guid.NewGuid().ToString("N")+".json");
        using var requestPin=new FileStream(requestPath,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.Read,4096,FileOptions.WriteThrough);
        requestPin.Write(JsonSerializer.SerializeToUtf8Bytes(request));requestPin.Flush(true);
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (string part in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-File", script, "-RequestPath", requestPath }) start.ArgumentList.Add(part);
        using var process = Process.Start(start) ?? throw new IOException("PowerShell Windows indisponible");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            Task<string> output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            Task<string> error = process.StandardError.ReadToEndAsync(timeout.Token);
            process.WaitForExitAsync(timeout.Token).GetAwaiter().GetResult();
            string text = output.GetAwaiter().GetResult(); _ = error.GetAwaiter().GetResult();
            if (process.ExitCode != 0 || text.Length > 131072) {
                string category="unknown";
                try {using var failure=JsonDocument.Parse(text);if(failure.RootElement.TryGetProperty("ErrorType",out var type))category=type.GetString()??category;if(failure.RootElement.TryGetProperty("ErrorId",out var id))category+=";"+new string((id.GetString()??"").Where(c=>!char.IsControl(c)).Take(160).ToArray());}catch(JsonException){}
                throw new IOException("Opération réseau refusée ; Quarantine ; "+category);
            }
            var result = JsonSerializer.Deserialize<NativeResult>(text) ?? throw new InvalidDataException("Résultat réseau absent");
            if (result.OwnerHash != request.OwnerHash || result.NatName != request.NatName || result.PoolPrefix != request.PoolPrefix ||
                result.Pending != "" || result.Steps is null || result.Steps.Length == 0) throw new InvalidDataException("Résultat réseau non corrélé");
            return result;
        }
        catch
        {
            if (!process.HasExited) { process.Kill(entireProcessTree: true); process.WaitForExit(); }
            throw;
        }
    }

    private static void Quarantine(Lease lease)
    {
        lease.Quarantined = true;
        try
        {
            string path = Path.Combine(lease.Root, "gateway-quarantine.json");
            using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
            JsonSerializer.Serialize(file, new { Status = "Quarantine", lease.OwnerHash, lease.Nat, lease.Pool, Timestamp = DateTimeOffset.UtcNow });
            file.Flush(flushToDisk: true);
        }
        catch { /* Le bail persistant et/ou le journal natif empêchent également une réacquisition. */ }
    }

    private static void RequireProtectedPath(string path, bool directory)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed) throw new InvalidDataException("Chemin local fixe requis");
        FileSystemInfo item = directory ? new DirectoryInfo(path) : new FileInfo(path);
        if (!item.Exists) throw new FileNotFoundException("Chemin propriétaire ou script absent");
        bool leaf = true;
        for (FileSystemInfo? current = item; current is not null;
            current = current is FileInfo f ? f.Directory : ((DirectoryInfo)current).Parent)
        {
            if ((current.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Chemin redirigé");
            FileSystemSecurity acl = current is DirectoryInfo d ? d.GetAccessControl() : ((FileInfo)current).GetAccessControl();
            var raw = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
            if (raw.DiscretionaryAcl is null) throw new InvalidDataException("DACL obligatoire");
            var owner = (SecurityIdentifier?)acl.GetOwner(typeof(SecurityIdentifier)) ?? throw new InvalidDataException("Propriétaire du chemin absent");
            if (!owner.IsWellKnown(WellKnownSidType.LocalSystemSid) && !owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) &&
                owner.Value != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
                throw new InvalidDataException("Propriétaire du chemin non privilégié");
            var dangerous = leaf ? FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership :
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                var sid = (SecurityIdentifier)rule.IdentityReference;
                if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                    (rule.FileSystemRights & dangerous) != 0 && !sid.IsWellKnown(WellKnownSidType.LocalSystemSid) &&
                    !sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) &&
                    sid.Value != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
                    throw new InvalidDataException("Chemin modifiable par un principal non privilégié");
            }
            leaf = false;
        }
    }

    private sealed class Lease(string root, string nat, string pool, string path, string ownerHash, FileStream stream, Semaphore globalLease)
    {
        internal readonly string Root = root, Nat = nat, Pool = pool, Path = path, OwnerHash = ownerHash;
        internal readonly FileStream Stream = stream;
        internal readonly Semaphore GlobalLease = globalLease;
        internal int Peers;
        internal bool Quarantined;
    }
    private sealed record Request(string Action, uint InterfaceIndex, string InterfaceGuid, string LocalGatewayIp,
        string PeerClientIp, string PoolPrefix, string NatName, string OwnerDirectory, string OwnerHash);
    private sealed record NativeResult(string Status, string OwnerHash, string NatName, string PoolPrefix, string Pending, string[] Steps);
}
