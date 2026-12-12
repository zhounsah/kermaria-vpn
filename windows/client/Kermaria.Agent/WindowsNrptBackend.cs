using System.IO;

namespace Kermaria.Agent;

// A production implementation must enumerate local AND effective policy, return a
// complete stable snapshot, and refuse deletion if its compare fails. No native
// implementation is enabled until those semantics have been verified on Windows.
internal sealed record NrptRule(string Id, string[] Namespaces, string[] Servers, string Marker, string Snapshot, string Policy = "");
internal sealed record NrptEffectiveRule(string Namespace, string[] Servers, string Snapshot, string Policy = "");
// Only use when the API can prove the OS deletion was never invoked.
internal sealed class NrptDeleteNotAttemptedException(string message) : IOException(message);
internal interface INrptApi
{
    NrptRule[] ListLocal();
    NrptEffectiveRule[] ListEffective();
    NrptRule Create(string nameSpace, string[] servers, string marker);
    void DeleteIfUnchanged(NrptRule snapshot);
}
internal sealed class UnavailableNrptApi : INrptApi
{
    private static InvalidOperationException Unavailable() => new("Backend CIM NRPT non qualifié");
    public NrptRule[] ListLocal() => throw Unavailable();
    public NrptEffectiveRule[] ListEffective() => throw Unavailable();
    public NrptRule Create(string nameSpace, string[] servers, string marker) => throw Unavailable();
    public void DeleteIfUnchanged(NrptRule snapshot) => throw Unavailable();
}

internal sealed class NetworkBackendRouter(INetworkChangeBackend routes, INetworkChangeBackend dns) : INetworkChangeBackend
{
    private INetworkChangeBackend For(NetworkOperation op) => op.Kind switch {
        "route" => routes, "dns" => dns, _ => throw new InvalidDataException("Type réseau inconnu") };
    public void VerifyAdapter(string identity, int index) => routes.VerifyAdapter(identity, index);
    public NetworkObjectState Inspect(NetworkChangeSet set, NetworkOperation op) => For(op).Inspect(set, op);
    public void Create(NetworkChangeSet set, NetworkOperation op) => For(op).Create(set, op);
    public void DeleteOwned(NetworkChangeSet set, NetworkOperation op) => For(op).DeleteOwned(set, op);
}

internal sealed class WindowsNrptBackend(INrptApi api, string markerPrefix = "KermariaVPN-LAB_ONLY-") : INetworkChangeBackend
{
    private sealed record Claim(string Profile, Guid Generation, string Adapter, NrptRule Snapshot);
    private readonly Dictionary<Guid, Claim> claims = [];
    private readonly HashSet<Guid> uncertain = [];
    public void VerifyAdapter(string identity, int index) { }

    // Conservatively treat ancestor/descendant and wildcard namespaces as conflicts.
    private static bool Overlap(string existing, string target)
    {
        string x = existing.Trim().TrimStart('.').TrimEnd('.');
        if (x.Length == 0 || x.Contains('*') || x.Contains('/') || x.Contains(':')) return true;
        return x.Equals(target, StringComparison.OrdinalIgnoreCase) ||
            x.EndsWith("." + target, StringComparison.OrdinalIgnoreCase) ||
            target.EndsWith("." + x, StringComparison.OrdinalIgnoreCase);
    }
    private static void Check(NetworkOperation op)
    {
        if (op.Kind != "dns" || string.IsNullOrEmpty(op.Key) || op.Key != op.Key.ToLowerInvariant() ||
            op.Key.StartsWith('.') || op.Key.EndsWith('.') || op.Key.Split('.').Length < 2 ||
            op.Key.Split('.').Any(x => x.Length is < 1 or > 63 || x.StartsWith('-') || x.EndsWith('-') ||
                x.Any(c => !(char.IsAsciiLetterOrDigit(c) || c == '-'))) ||
            op.Id == Guid.Empty || string.IsNullOrEmpty(op.Value)) throw new InvalidDataException("Règle DNS invalide");
    }
    private static bool Same(NrptRule a, NrptRule b) => a.Id == b.Id && a.Marker == b.Marker && a.Snapshot == b.Snapshot && a.Policy == b.Policy &&
        a.Namespaces.SequenceEqual(b.Namespaces) && a.Servers.SequenceEqual(b.Servers);
    private static NrptRule Copy(NrptRule rule) => rule with
    {
        Namespaces = rule.Namespaces.ToArray(), Servers = rule.Servers.ToArray()
    };
    internal bool ConfirmAbsent(NetworkOperation[] operations)
    {
        foreach (var operation in operations) Check(operation);
        var local = api.ListLocal();
        if (operations.Any(operation => local.Any(rule => rule.Namespaces.Any(value => Overlap(value, operation.Key)))))
            return false;
        var effective = api.ListEffective();
        return operations.All(operation => !effective.Any(rule => Overlap(rule.Namespace, operation.Key)));
    }

    public NetworkObjectState Inspect(NetworkChangeSet set, NetworkOperation op)
    {
        Check(op);
        var local = api.ListLocal().Where(r => r.Namespaces.Any(x => Overlap(x, op.Key))).ToArray();
        var effective = api.ListEffective().Where(x => Overlap(x.Namespace, op.Key)).ToArray();
        if (local.Length == 0 && effective.Length == 0) { claims.Remove(op.Id); uncertain.Remove(op.Id); return NetworkObjectState.Absent; }
        if (!claims.TryGetValue(op.Id, out var claim)) return NetworkObjectState.Conflict;
        if (uncertain.Contains(op.Id) || local.Length != 1 || effective.Length != 1 ||
            !string.Equals(effective[0].Namespace, "." + op.Key, StringComparison.OrdinalIgnoreCase) ||
            !effective[0].Servers.SequenceEqual(local[0].Servers, StringComparer.OrdinalIgnoreCase) ||
            effective[0].Policy != local[0].Policy ||
            claim.Profile != set.ProfileId || claim.Generation != set.SessionGeneration || claim.Adapter != set.AdapterIdentity ||
            !Same(local[0], claim.Snapshot))
        { uncertain.Add(op.Id); return NetworkObjectState.Ambiguous; }
        return NetworkObjectState.Owned;
    }
    public void Create(NetworkChangeSet set, NetworkOperation op)
    {
        Check(op);
        if (Inspect(set, op) != NetworkObjectState.Absent) throw new InvalidOperationException("Conflit NRPT");
        var marker = markerPrefix + op.Id.ToString("N");
        var rule = api.Create("." + op.Key, op.Value.Split(','), marker);
        if (string.IsNullOrWhiteSpace(rule.Id) || string.IsNullOrWhiteSpace(rule.Snapshot) || rule.Marker != marker ||
            !rule.Namespaces.SequenceEqual(new[] { "." + op.Key }) || !rule.Servers.SequenceEqual(op.Value.Split(',')))
            throw new InvalidOperationException("Règle NRPT créée non identifiable");
        claims.Add(op.Id, new(set.ProfileId, set.SessionGeneration, set.AdapterIdentity, Copy(rule)));
        if (Inspect(set, op) != NetworkObjectState.Owned) throw new InvalidOperationException("Propriété NRPT non confirmée");
    }
    public void DeleteOwned(NetworkChangeSet set, NetworkOperation op)
    {
        if (Inspect(set, op) != NetworkObjectState.Owned || !claims.TryGetValue(op.Id, out var claim))
            throw new InvalidOperationException("Propriété NRPT ambiguë : suppression refusée");
        try { api.DeleteIfUnchanged(Copy(claim.Snapshot)); }
        catch (NrptDeleteNotAttemptedException) { throw; }
        catch { uncertain.Add(op.Id); throw; }
        // If the subsequent observation fails, a retry is unsafe even if an
        // identical-looking object later appears. Keep the claim for diagnosis.
        uncertain.Add(op.Id);
        if (Inspect(set, op) != NetworkObjectState.Absent) throw new InvalidOperationException("Absence NRPT non confirmée");
    }
}
