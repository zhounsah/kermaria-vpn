using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal sealed record LedgerRequest(Guid RequestId, string Digest, string State, byte[]? ProtectedReply);
internal sealed record LedgerLease(Guid LeaseId, string ClientId, string State, NativeBackendContext? Context = null, NativeBackendStage? Stage = null, NativeHostCryptoBinding? Proof = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] LedgerIkev2Fence? Ikev2 = null);
internal sealed record LedgerIkev2Fence(ulong Generation, ulong? Prior);
internal sealed record LedgerProtocols(long Revision, string[] Enabled);
internal sealed record LedgerDocument(string Schema, Guid Identity, string ConfigDigest, long Epoch, long Sequence, LedgerRequest[] Requests, LedgerLease[] Leases,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] LedgerProtocols? Protocols = null);
internal interface IHostLedgerStore { bool Exists(string name); byte[] Read(string name); void Write(string name, byte[] bytes); byte[] Protect(byte[] bytes); byte[] Unprotect(byte[] bytes); }
internal sealed class FileHostLedgerStore(string root) : IHostLedgerStore
{
    public bool Exists(string name) => File.Exists(Path.Combine(root, name));
    public byte[] Read(string name) { var p = Path.Combine(root, name); HostStateSecurity.PrivatePath(p, false); var info = new FileInfo(p); if (info.Length > 32 * 1024 * 1024) throw new InvalidDataException("Journal trop grand."); return File.ReadAllBytes(p); }
    public void Write(string name, byte[] bytes) => HostStateSecurity.AtomicWrite(Path.Combine(root, name), bytes);
    public byte[] Protect(byte[] bytes) => ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine);
    public byte[] Unprotect(byte[] bytes) => ProtectedData.Unprotect(bytes, null, DataProtectionScope.LocalMachine);
}

/// <summary>Intentions durables avant effets ; jamais d'éviction de tombstone ou remise à zéro implicite.</summary>
internal sealed class HostLedger
{
    private readonly object gate = new();
    private readonly IHostLedgerStore store;
    private LedgerDocument data;
    private bool failed;
    public bool Failed { get { lock(gate) return failed; } }
    public long Epoch { get { lock (gate) return data.Epoch; } }
    public long Sequence { get { lock (gate) return data.Sequence; } }
    public bool IsClosed(Guid id) { lock(gate) return data.Leases.Any(l => l.LeaseId == id && l.State == "closed"); }
    public LedgerLease[] Unclosed { get { lock (gate) return data.Leases.Where(l => l.State != "closed").ToArray(); } }
    internal LedgerProtocols? Protocols { get { lock (gate) return data.Protocols; } }
    internal HostLedger(IHostLedgerStore store, string configDigest)
    {
        this.store = store;
        bool anchor = store.Exists("host-anchor.json"), ledger = store.Exists("host-ledger.json");
        if (anchor != ledger) throw new InvalidDataException("État partiel : récupération explicite requise, aucun reset.");
        if (!anchor)
        {
            data = new("kermaria-native-host-ledger-v1", Guid.NewGuid(), configDigest, 1, 0, [], []);
            // Si la deuxième écriture échoue, l'ancre interdit toute initialisation permissive ultérieure.
            Persist();
        }
        else
        {
            var a = StrictJson.Read<LedgerAnchor>(store.Read("host-anchor.json"));
            var bytes = store.Read("host-ledger.json"); data = ReadLedger(bytes);
            if (a.Identity != data.Identity || a.ConfigDigest != configDigest || data.ConfigDigest != configDigest || a.Epoch != data.Epoch || a.Sequence != data.Sequence || a.Digest != Convert.ToHexString(SHA256.HashData(bytes))) throw new InvalidDataException("Journal d'une autre configuration ou écriture/repli incohérent.");
            data = data with { Epoch = checked(data.Epoch + 1) }; Persist();
        }
    }
    private static LedgerDocument ReadLedger(byte[] bytes)
    {
        if (bytes.Length == 0 || bytes.Length > 32 * 1024 * 1024) throw new InvalidDataException("Journal invalide.");
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 12 });
        StrictJson.NoDuplicates(document.RootElement);
        var value = document.Deserialize<LedgerDocument>(ManagedNativeContract.Json) ?? throw new InvalidDataException("Journal vide.");
        if (value.Schema != "kermaria-native-host-ledger-v1" || value.Identity == Guid.Empty || value.Epoch <= 0 || value.Sequence < 0 || value.Requests.Length > 65536 || value.Leases.Length > 65536 || value.Requests.Select(x => x.RequestId).Distinct().Count() != value.Requests.Length || value.Leases.Select(x => x.LeaseId).Distinct().Count() != value.Leases.Length || value.Requests.Any(r => r.RequestId == Guid.Empty || !ManagedNativeContract.Hash(r.Digest) || r.State is not ("pending" or "completed") || r.State == "completed" && r.ProtectedReply is null) || value.Leases.Any(l => l.LeaseId == Guid.Empty || !ManagedNativeContract.Id(l.ClientId) || l.State is not ("opening" or "staged" or "active" or "closing" or "closed")))
            throw new InvalidDataException("Journal incohérent.");
        if (value.Protocols is { } protocols && (protocols.Revision <= 1 || !ValidProtocols(protocols.Enabled)))
            throw new InvalidDataException("Sélection des protocoles incohérente.");
        foreach (var lease in value.Leases)
        {
            if (lease.Ikev2 is { } fence && (lease.Context?.Protocol != "ikev2" || fence.Generation == 0 ||
                fence.Generation > (ulong)value.Sequence || fence.Prior is 0 || fence.Prior >= fence.Generation))
                throw new InvalidDataException("Génération IKEv2 incohérente.");
        }
        return value;
    }
    internal static bool ValidProtocols(string[]? protocols) => protocols is { Length: <= 3 } &&
        protocols.All(ManagedNativeContract.Protocol) && protocols.Distinct(StringComparer.Ordinal).Count() == protocols.Length;

    internal void SaveProtocols(long expected, string[] enabled)
    {
        lock (gate)
        {
            Healthy();
            if (expected != (data.Protocols?.Revision ?? 1) || !ValidProtocols(enabled))
                throw new InvalidDataException("Sélection des protocoles modifiée ou invalide.");
            data = data with { Sequence = checked(data.Sequence + 1), Protocols = new(checked(expected + 1), (string[])enabled.Clone()) };
            Persist();
        }
    }
    public byte[]? Begin(Guid requestId, string digest)
    {
        lock (gate)
        {
            Healthy();
            if (requestId == Guid.Empty || !ManagedNativeContract.Hash(digest)) throw new InvalidDataException("Identifiant/digest invalide.");
            var previous = data.Requests.SingleOrDefault(r => r.RequestId == requestId);
            if (previous is not null)
            {
                if (previous.Digest != digest) throw new UnauthorizedAccessException("RequestId réutilisé pour un autre contexte.");
                if (previous.State != "completed") throw new InvalidOperationException("Effet précédent non confirmé : reprise explicite requise.");
                try { return store.Unprotect(previous.ProtectedReply!); } catch { failed = true; throw; }
            }
            if (data.Requests.Length >= 65536) throw new InvalidOperationException("Capacité du journal atteinte ; aucune éviction.");
            data = data with { Sequence = checked(data.Sequence + 1), Requests = [.. data.Requests, new(requestId, digest, "pending", null)] }; Persist(); return null;
        }
    }
    public void Complete(Guid requestId, string digest, byte[] response)
    {
        lock (gate)
        {
            Healthy();
            var current = data.Requests.Single(r => r.RequestId == requestId && r.Digest == digest && r.State == "pending");
            var completed = current with { State = "completed", ProtectedReply = store.Protect(response) };
            data = data with { Sequence = checked(data.Sequence + 1), Requests = data.Requests.Select(r => r.RequestId == requestId ? completed : r).ToArray() }; Persist();
        }
    }
    public void Lease(Guid leaseId, string clientId, string state, NativeBackendContext? context = null, NativeBackendStage? stage = null, NativeHostCryptoBinding? proof = null)
    {
        lock (gate)
        {
            Healthy();
            if (leaseId == Guid.Empty || !ManagedNativeContract.Id(clientId) || state is not ("opening" or "staged" or "active" or "closing" or "closed")) throw new InvalidDataException("État de bail invalide.");
            var previous = data.Leases.SingleOrDefault(l => l.LeaseId == leaseId);
            if (previous is not null && (previous.ClientId != clientId || previous.State == "closed" && state != "closed")) throw new UnauthorizedAccessException("Tombstone de bail ou client différent.");
            if (state != "closed" && data.Leases.Any(l => l.ClientId == clientId && l.LeaseId != leaseId && l.State != "closed")) throw new InvalidOperationException("Client déjà détenteur d'un bail.");
            if (previous is null && data.Leases.Length >= 65536) throw new InvalidOperationException("Capacité tombstones atteinte.");
            if(stage is not null && stage.SecretMaterial.Length != 0) throw new InvalidDataException("Secret interdit dans les métadonnées du journal.");
            var next = new LedgerLease(leaseId, clientId, state, context ?? previous?.Context, stage ?? previous?.Stage, proof ?? previous?.Proof, previous?.Ikev2);
            data = data with { Sequence = checked(data.Sequence + 1), Leases = previous is null ? [.. data.Leases, next] : data.Leases.Select(l => l.LeaseId == leaseId ? next : l).ToArray() }; Persist();
        }
    }

    internal ulong ReserveIkev2Generation(Guid leaseId)
    {
        lock (gate)
        {
            Healthy();
            var lease = data.Leases.Single(l => l.LeaseId == leaseId);
            if (lease.Context?.Protocol != "ikev2" || lease.State is not ("staged" or "active"))
                throw new UnauthorizedAccessException("Le bail IKEv2 ne peut pas être armé dans cet état.");
            var sequence = checked(data.Sequence + 1);
            var next = lease with { Ikev2 = new((ulong)sequence, lease.Ikev2?.Generation) };
            data = data with { Sequence = sequence, Leases = data.Leases.Select(l => l.LeaseId == leaseId ? next : l).ToArray() };
            Persist();
            return (ulong)sequence;
        }
    }
    private void Healthy() { if(failed) throw new InvalidDataException("Journal non durable : instance fermée, aucun reset."); }
    private void Persist()
    {
        try
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(data, ManagedNativeContract.Json);
            if(bytes.Length > 32 * 1024 * 1024) throw new InvalidDataException("Capacité durable atteinte, aucun effacement.");
            var anchor = new LedgerAnchor(data.Identity, data.ConfigDigest, data.Epoch, data.Sequence, Convert.ToHexString(SHA256.HashData(bytes)));
            // Ancre en premier : une interruption entre fichiers provoque un refus, jamais un retour au compteur antérieur.
            store.Write("host-anchor.json", JsonSerializer.SerializeToUtf8Bytes(anchor, ManagedNativeContract.Json));
            store.Write("host-ledger.json", bytes);
        }
        catch { failed = true; throw; }
    }
    private sealed record LedgerAnchor(Guid Identity, string ConfigDigest, long Epoch, long Sequence, string Digest);
}




