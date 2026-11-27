using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.NetworkAccess;

public sealed record NetworkAccessNetwork(string Id, string Name, int VlanId, string PrefixIPv4);
public sealed record NetworkAccessProfile(string Id, string Name, bool AllNetworks, string[] NetworkIds);
public sealed record NetworkAccessAssignment(string ClientId, string CertificateSha256, string ProfileId);
public sealed record NetworkAccessConfiguration(long Revision, NetworkAccessNetwork[] Networks, NetworkAccessProfile[] Profiles, NetworkAccessAssignment[] Assignments);
public sealed record NetworkAccessResolution(long Revision, string Status, string[] Prefixes);
internal sealed record NetworkAccessEvent(Guid Key, string Actor, string Organization, string ReasonHash, string Fingerprint, DateTimeOffset At, NetworkAccessConfiguration Configuration);
internal sealed record NetworkAccessJournal(int Format, NetworkAccessEvent[] Events);

// One exclusive writer per protected root. The gateway must authenticate the certificate itself.
public sealed class NetworkAccessStore : IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 16 };
    private readonly object sync = new();
    private readonly string root, path, organization;
    private readonly Action<string> directoryGuard, fileGuard;
    private readonly FileStream lease;
    private readonly List<NetworkAccessEvent> events = [];
    private byte[]? hash;
    private bool poisoned;
    private const int MaxBytes = 16 * 1024 * 1024;

    public NetworkAccessStore(string rootPath, string organization) : this(rootPath, organization, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile) { }
    internal NetworkAccessStore(string rootPath, string organization, Action<string> directoryGuard, Action<string> fileGuard)
    {
        if (!Path.IsPathFullyQualified(rootPath) || organization is null || !ManagedNativeContract.Id(organization)) throw new InvalidDataException("Stockage invalide.");
        root = Path.GetFullPath(rootPath); this.organization = organization; this.directoryGuard = directoryGuard; this.fileGuard = fileGuard;
        directoryGuard(root); path = Path.Combine(root, "network-access.v1.json");
        var lockPath = Path.Combine(root, "network-access.lock"); CheckFile(lockPath);
        bool existed = File.Exists(lockPath);
        lease = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
        try {
            fileGuard(lockPath); CheckFile(path);
            if (!File.Exists(path)) {
                if (existed) throw new InvalidDataException("Journal manquant après initialisation.");
                var initial = JsonSerializer.SerializeToUtf8Bytes(new NetworkAccessJournal(1, []), Json);
                using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { output.Write(initial); output.Flush(true); }
                fileGuard(path);
            }
            if (File.Exists(path)) {
                var bytes = File.ReadAllBytes(path); if (bytes.Length is <= 0 or > MaxBytes) throw new InvalidDataException("Journal invalide.");
                using var doc = JsonDocument.Parse(bytes); ConfigurationStore.Unique(doc.RootElement);
                var data = doc.Deserialize<NetworkAccessJournal>(Json) ?? throw new InvalidDataException();
                if (data.Format != 1 || data.Events is null || data.Events.Length > 4096) throw new InvalidDataException();
                var keys = new HashSet<Guid>(); long revision = 0;
                foreach (var entry in data.Events) {
                    if (entry is null || entry.Configuration is null || entry.Organization != organization || entry.Key == Guid.Empty || !keys.Add(entry.Key) || entry.Configuration.Revision != ++revision ||
                        string.IsNullOrEmpty(entry.Actor) || !HashText(entry.ReasonHash) || !HashText(entry.Fingerprint)) throw new InvalidDataException("Journal incohérent.");
                    try { Validate(entry.Configuration); } catch (ArgumentException e) { throw new InvalidDataException("Configuration du journal invalide.", e); }
                    events.Add(entry);
                }
                hash = SHA256.HashData(bytes);
            }
        } catch { lease.Dispose(); throw; }
    }
    private void CheckFile(string file) { if (File.Exists(file)) fileGuard(file); }
    private void CheckCurrent()
    {
        if (poisoned) throw new IOException("Journal indisponible.");
        directoryGuard(root); CheckFile(path);
        if (hash is null) { if (File.Exists(path)) throw new IOException("Journal modifié."); }
        else { if (!File.Exists(path) || !CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(File.ReadAllBytes(path)))) throw new IOException("Journal modifié."); }
    }
    private static NetworkAccessConfiguration Empty() => new(0, [], [], []);
    public NetworkAccessConfiguration Read() { lock (sync) { CheckCurrent(); return Clone(events.Count == 0 ? Empty() : events[^1].Configuration); } }
    private static NetworkAccessConfiguration Clone(NetworkAccessConfiguration c) => new(c.Revision, c.Networks.ToArray(), c.Profiles.Select(p => p with { NetworkIds = p.NetworkIds.ToArray() }).ToArray(), c.Assignments.ToArray());
    public (NetworkAccessConfiguration Configuration, bool Created) Put(Principal actor, Guid key, string reasonHash, NetworkAccessConfiguration input, DateTimeOffset now)
    {
        lock (sync) {
            CheckCurrent();
            if (actor.Role != "admin" || actor.Organization != organization || string.IsNullOrEmpty(actor.Name) || key == Guid.Empty || !HashText(reasonHash)) throw new InvalidDataException("Autorisation invalide.");
            Validate(input);
            var fingerprint = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { actor = actor.Name, actor.Organization, reasonHash, input }, Json)));
            var old = events.SingleOrDefault(e => e.Key == key);
            if (old is not null) { if (old.Fingerprint != fingerprint) throw new InvalidDataException("Conflit de rejeu."); return (Clone(old.Configuration), false); }
            var revision = events.Count == 0 ? 0 : events[^1].Configuration.Revision;
            if (input.Revision != revision || revision == long.MaxValue || events.Count >= 4096) throw new InvalidDataException("Révision périmée.");
            var next = Clone(input with { Revision = revision + 1 });
            var entry = new NetworkAccessEvent(key, actor.Name, actor.Organization, reasonHash, fingerprint, now, next);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(new NetworkAccessJournal(1, [.. events, entry]), Json);
            if (bytes.Length > MaxBytes) throw new IOException("Journal saturé.");
            string temp = Path.Combine(root, "network-access." + Guid.NewGuid().ToString("N") + ".tmp");
            try {
                using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { output.Write(bytes); output.Flush(true); }
                fileGuard(temp); CheckCurrent(); File.Move(temp, path, true); fileGuard(path);
                hash = SHA256.HashData(bytes); events.Add(entry);
            } catch { poisoned = true; throw; }
            return (Clone(next), true);
        }
    }
    public NetworkAccessResolution Resolve(string clientId, string certificateSha256, DateTimeOffset now)
    {
        lock (sync) {
            CheckCurrent(); var c = events.Count == 0 ? Empty() : events[^1].Configuration;
            if (!ManagedNativeContract.Id(clientId ?? "") || !HashText(certificateSha256 ?? "")) return new(c.Revision, "denied", []);
            var a = c.Assignments.SingleOrDefault(x => x.ClientId == clientId && string.Equals(x.CertificateSha256, certificateSha256, StringComparison.OrdinalIgnoreCase));
            if (a is null) return new(c.Revision, "denied", []);
            var profile = c.Profiles.Single(x => x.Id == a.ProfileId);
            return new(c.Revision, "configured_not_applied", c.Networks.Where(n => profile.AllNetworks || profile.NetworkIds.Contains(n.Id, StringComparer.Ordinal)).Select(n => n.PrefixIPv4).ToArray());
        }
    }
    public NetworkAccessResolution Preview(string clientId)
    {
        lock (sync) {
            CheckCurrent(); var c = events.Count == 0 ? Empty() : events[^1].Configuration;
            var a = c.Assignments.SingleOrDefault(x => x.ClientId == clientId);
            if (a is null) return new(c.Revision, "denied", []);
            var profile = c.Profiles.Single(x => x.Id == a.ProfileId);
            return new(c.Revision, "configured_not_applied", c.Networks.Where(n => profile.AllNetworks || profile.NetworkIds.Contains(n.Id, StringComparer.Ordinal)).Select(n => n.PrefixIPv4).ToArray());
        }
    }
    private static bool HashText(string value) => value is { Length: 64 } && value.All(c => char.IsAsciiHexDigit(c));
    private static bool Name(string s) => !string.IsNullOrWhiteSpace(s) && s == s.Trim() && s.Length <= 128 && !s.Any(char.IsControl);
    private static (uint Start, uint End) Prefix(string value)
    {
        var parts = (value ?? "").Split('/');
        if (parts.Length != 2 || !int.TryParse(parts[1], out var bits) || bits is < 8 or > 32 || parts[1] != bits.ToString() ||
            !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != parts[0]) throw new ArgumentException("Préfixe IPv4 invalide.");
        var b = ip.GetAddressBytes(); uint address = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        uint mask = uint.MaxValue << (32 - bits); uint end = address | ~mask;
        if ((address & mask) != address || !((address >= 0x0a000000u && end <= 0x0affffffu) || (address >= 0xac100000u && end <= 0xac1fffffu) || (address >= 0xc0a80000u && end <= 0xc0a8ffffu))) throw new ArgumentException("Préfixe privé canonique requis.");
        return (address, end);
    }
    private static void Validate(NetworkAccessConfiguration c)
    {
        if (c is null || c.Revision < 0 || c.Networks is null || c.Profiles is null || c.Assignments is null || c.Networks.Length > 1024 || c.Profiles.Length > 1024 || c.Assignments.Length > 4096) throw new ArgumentException("Configuration invalide.");
        if (c.Networks.Any(n => n is null || !ManagedNativeContract.Id(n.Id ?? "") || !Name(n.Name) || n.VlanId is < 1 or > 4094) || c.Networks.Select(n => n.Id).Distinct(StringComparer.Ordinal).Count() != c.Networks.Length || c.Networks.Select(n => n.VlanId).Distinct().Count() != c.Networks.Length) throw new ArgumentException("Réseau invalide.");
        var ranges = c.Networks.Select(n => Prefix(n.PrefixIPv4)).OrderBy(r => r.Start).ToArray();
        for (int i = 1; i < ranges.Length; i++) if (ranges[i].Start <= ranges[i-1].End) throw new ArgumentException("Chevauchement interdit.");
        var networks = c.Networks.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
        if (c.Profiles.Any(p => p is null || !ManagedNativeContract.Id(p.Id ?? "") || !Name(p.Name) || p.NetworkIds is null || p.NetworkIds.Any(id => id is null || !networks.Contains(id)) || p.NetworkIds.Distinct(StringComparer.Ordinal).Count() != p.NetworkIds.Length || (p.AllNetworks && p.NetworkIds.Length != 0)) || c.Profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != c.Profiles.Length) throw new ArgumentException("Profil invalide.");
        var profiles = c.Profiles.Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        if (c.Assignments.Any(a => a is null || !ManagedNativeContract.Id(a.ClientId ?? "") || !HashText(a.CertificateSha256 ?? "") || !profiles.Contains(a.ProfileId ?? "")) || c.Assignments.Select(a => a.ClientId).Distinct(StringComparer.Ordinal).Count() != c.Assignments.Length || c.Assignments.Select(a => a.CertificateSha256).Distinct(StringComparer.OrdinalIgnoreCase).Count() != c.Assignments.Length) throw new ArgumentException("Affectation invalide.");
    }
    public void Dispose() { lock (sync) { poisoned = true; lease.Dispose(); } }
}
