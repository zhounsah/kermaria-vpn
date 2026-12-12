using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace Kermaria.Agent;

// A backend must distinguish an object created for this operation from an identical
// object created by another actor, including after process termination.
internal enum NetworkObjectState { Absent, Owned, Conflict, Ambiguous }
internal sealed record SplitRoute(string Prefix, string NextHop);
internal sealed record SplitDns(string Suffix, string[] Servers);
internal sealed record NetworkChangeSet(string ProfileId, Guid SessionGeneration, string AdapterIdentity,
    int InterfaceIndex, string[] ApprovedPrefixes, SplitDns[] ApprovedDns, SplitRoute[] Routes, SplitDns[] Dns);
internal sealed record NetworkOperation(Guid Id, string Kind, string Key, string Value);
internal sealed record NetworkJournal(NetworkChangeSet ChangeSet, NetworkOperation[] Operations);

internal interface INetworkChangeBackend
{
    // Must reject absent, physical, ambiguous or unexpectedly changed adapters.
    void VerifyAdapter(string identity, int interfaceIndex);
    NetworkObjectState Inspect(NetworkChangeSet changeSet, NetworkOperation operation);
    void Create(NetworkChangeSet changeSet, NetworkOperation operation);
    void DeleteOwned(NetworkChangeSet changeSet, NetworkOperation operation);
}

internal interface INetworkJournal
{
    NetworkJournal? Read();
    // Save must be durable before returning, including after process interruption.
    void Save(NetworkJournal journal);
    void Clear();
}

internal sealed class NetworkChangeManager(INetworkChangeBackend backend, INetworkJournal journal, bool preflightBeforeApply = false)
{
    private readonly object gate = new();

    internal void ApplyConnected(NetworkChangeSet changeSet)
    {
        lock (gate)
        {
            var desired = Validate(changeSet);
            backend.VerifyAdapter(changeSet.AdapterIdentity, changeSet.InterfaceIndex);
            var existing = journal.Read();
            if (existing is not null)
            {
                ValidateJournal(existing);
                if (!Equivalent(existing.ChangeSet, changeSet)) throw new InvalidOperationException("Réseau précédent non réconcilié");
                foreach (var operation in existing.Operations)
                    if (backend.Inspect(changeSet, operation) != NetworkObjectState.Owned)
                        throw new InvalidOperationException("Propriété réseau non confirmée");
                return;
            }
            // The Password DNS path verifies that it can inspect the initial
            // policy before it creates a journal. Keep the per-operation check
            // as well, since external DNS policy can change after this read.
            if (preflightBeforeApply)
                foreach (var operation in desired)
                    if (backend.Inspect(changeSet, operation) != NetworkObjectState.Absent)
                        throw new InvalidOperationException("Conflit réseau préexistant");
            // Predeclare every operation. A backend must be able to recognize the
            // operation even if the service dies immediately after an OS mutation.
            var entry = new NetworkJournal(changeSet, desired);
            journal.Save(entry);
            try
            {
                foreach (var operation in desired)
                {
                    backend.VerifyAdapter(changeSet.AdapterIdentity, changeSet.InterfaceIndex);
                    if (backend.Inspect(changeSet, operation) != NetworkObjectState.Absent)
                        throw new InvalidOperationException("Conflit réseau préexistant");
                    backend.Create(changeSet, operation);
                    backend.VerifyAdapter(changeSet.AdapterIdentity, changeSet.InterfaceIndex);
                    if (backend.Inspect(changeSet, operation) != NetworkObjectState.Owned)
                        throw new InvalidOperationException("Propriété réseau non confirmée");
                }
            }
            catch (Exception error)
            {
                // If reconciliation fails, preserve the journal and surface the failure.
                try { RollbackCore(entry); }
                catch (Exception cleanup) when (preflightBeforeApply)
                { throw new AggregateException("Application et restitution du DNS signées non confirmées", error, cleanup); }
                throw;
            }
        }
    }

    internal void ReconcileAndRollback()
    {
        lock (gate)
        {
            var entry = journal.Read();
            if (entry is null) return;
            ValidateJournal(entry);
            backend.VerifyAdapter(entry.ChangeSet.AdapterIdentity, entry.ChangeSet.InterfaceIndex);
            RollbackCore(entry);
        }
    }

    // The Password DNS journal only contains DNS operations. This recovery can
    // release it with positive evidence of absence and never mutates OS policy.
    internal static bool TryReconcileAbsentDns(INetworkJournal journal,
        Func<NetworkOperation[], bool> confirmAbsent)
    {
        var entry = journal.Read();
        if (entry is null) return true;
        ValidateJournal(entry);
        if (entry.Operations.Length == 0 || entry.Operations.Any(operation => operation.Kind != "dns") ||
            !confirmAbsent(entry.Operations))
            return false;
        if (JsonSerializer.Serialize(journal.Read()) != JsonSerializer.Serialize(entry))
            return false;
        journal.Clear();
        return true;
    }

    private static void ValidateJournal(NetworkJournal entry)
    {
        var expected = Validate(entry.ChangeSet);
        if (entry.Operations is null || entry.Operations.Length != expected.Length ||
            entry.Operations.Any(x => x is null || x.Id == Guid.Empty) ||
            entry.Operations.Select(x => x.Id).Distinct().Count() != entry.Operations.Length ||
            !entry.Operations.Select(x => (x.Kind, x.Key, x.Value)).SequenceEqual(expected.Select(x => (x.Kind, x.Key, x.Value))))
            throw new InvalidDataException("Journal réseau invalide");
    }

    private void RollbackCore(NetworkJournal entry)
    {
        bool failed = false;
        foreach (var operation in entry.Operations.Reverse())
        {
            try
            {
                backend.VerifyAdapter(entry.ChangeSet.AdapterIdentity, entry.ChangeSet.InterfaceIndex);
                var state = backend.Inspect(entry.ChangeSet, operation);
                if (state == NetworkObjectState.Absent) continue;
                if (state == NetworkObjectState.Owned)
                {
                    backend.DeleteOwned(entry.ChangeSet, operation);
                    if (backend.Inspect(entry.ChangeSet, operation) != NetworkObjectState.Absent) failed = true;
                }
                else failed = true;
            }
            catch { failed = true; }
        }
        if (failed) throw new InvalidOperationException("Rollback réseau ambigu ou non confirmé");
        journal.Clear();
    }

    private static bool Equivalent(NetworkChangeSet a, NetworkChangeSet b) =>
        JsonSerializer.Serialize(a) == JsonSerializer.Serialize(b);

    private static NetworkOperation[] Validate(NetworkChangeSet c)
    {
        if (string.IsNullOrWhiteSpace(c.ProfileId) || c.ProfileId.Length > 64 || c.SessionGeneration == Guid.Empty ||
            string.IsNullOrWhiteSpace(c.AdapterIdentity) || c.AdapterIdentity.Length > 256 || c.InterfaceIndex <= 0 ||
            c.ApprovedPrefixes is null || c.ApprovedDns is null || c.Routes is null || c.Dns is null ||
            c.Routes.Length > 64 || c.Dns.Length > 32 || c.ApprovedPrefixes.Length > 64 || c.ApprovedDns.Length > 32)
            throw new InvalidDataException("Paramètres réseau invalides");
        var allowed = c.ApprovedPrefixes.Select(ParsePrefix).ToArray();
        var authorizedDns = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (var dns in c.ApprovedDns)
        {
            if (dns is null || dns.Servers is null || dns.Servers.Length is < 1 or > 4 ||
                dns.Servers.Any(s => !ValidServer(s)) || !authorizedDns.TryAdd(ParseSuffix(dns.Suffix), dns.Servers))
                throw new InvalidDataException("Autorisation DNS invalide");
        }
        var operations = new List<NetworkOperation>();
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var route in c.Routes)
        {
            if (route is null) throw new InvalidDataException("Route absente");
            var prefix = ParsePrefix(route.Prefix);
            // The signed grant lists concrete routes. A narrower prefix is a
            // different route and must have its own explicit authorization.
            if (!allowed.Any(a => prefix.Length == a.Length && prefix.Address == a.Address) ||
                !IPAddress.TryParse(route.NextHop, out var hop) || hop.AddressFamily != AddressFamily.InterNetwork ||
                hop.ToString() != route.NextHop || !PrivateAddress(hop.GetAddressBytes()))
                throw new InvalidDataException("Route hors périmètre");
            if (!keys.Add("route:" + route.Prefix)) throw new InvalidDataException("Route dupliquée");
            operations.Add(new(Guid.NewGuid(), "route", route.Prefix, route.NextHop));
        }
        foreach (var dns in c.Dns)
        {
            if (dns is null || dns.Servers is null || dns.Servers.Length is < 1 or > 4) throw new InvalidDataException("DNS invalide");
            string suffix = ParseSuffix(dns.Suffix);
            if (!authorizedDns.TryGetValue(suffix, out var servers) || !servers.SequenceEqual(dns.Servers) ||
                !keys.Add("dns:" + suffix) || dns.Servers.Any(s => !ValidServer(s)))
                throw new InvalidDataException("DNS hors périmètre");
            operations.Add(new(Guid.NewGuid(), "dns", suffix, string.Join(',', dns.Servers)));
        }
        return operations.ToArray();
    }

    private static bool ValidServer(string value) => IPAddress.TryParse(value, out var ip) &&
        ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() == value &&
        PrivateAddress(ip.GetAddressBytes());

    private static bool PrivateAddress(byte[] bytes) => bytes[0] == 10 ||
        (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) || (bytes[0] == 192 && bytes[1] == 168);

    private static string ParseSuffix(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 253 || value != value.ToLowerInvariant() ||
            value.StartsWith('.') || value.EndsWith('.') || value.Split('.').Length < 2 ||
            value.Split('.').Any(label => label.Length is < 1 or > 63 || label.StartsWith('-') || label.EndsWith('-') ||
                label.Any(ch => !(char.IsAsciiLetterOrDigit(ch) || ch == '-'))))
            throw new InvalidDataException("Suffixe DNS invalide");
        return value;
    }

    private static (uint Address, uint Mask, int Length) ParsePrefix(string value)
    {
        var parts = value?.Split('/') ?? [];
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var address) || address.AddressFamily != AddressFamily.InterNetwork ||
            address.ToString() != parts[0] || !int.TryParse(parts[1], out var length) || length is < 1 or > 32 || length.ToString() != parts[1])
            throw new InvalidDataException("Préfixe IPv4 invalide");
        var bytes = address.GetAddressBytes();
        uint number = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        uint mask = uint.MaxValue << (32 - length);
        if ((number & mask) != number || !PrivateAddress(bytes) || !PrivateAddress(new byte[] {
            (byte)((number | ~mask) >> 24), (byte)((number | ~mask) >> 16), (byte)((number | ~mask) >> 8), (byte)(number | ~mask) }))
            throw new InvalidDataException("Préfixe IPv4 non canonique ou non privé");
        return (number, mask, length);
    }
}
