using System.Collections.Immutable;

namespace Kermaria.ManagedAdapters;

public enum AdapterChangeKind { Create, Rename, Remove }
public sealed record AdapterChange(AdapterChangeKind Kind, ManagedAdapter Adapter, Guid? WindowsInterfaceId);
public sealed record ActiveAdapterSession(SessionTarget Target, Guid SessionId);
public sealed record AdapterReconciliationPlan(ImmutableArray<ActiveAdapterSession> SessionsToDisconnect,
    ImmutableArray<AdapterChange> Changes);

public static class AdapterReconciliation
{
    // Inventaire et sessions produits par l'agent pour les cartes dont il a prouvé la propriété.
    // L'appelant doit sérialiser les opérations et revérifier la cible au moment de l'exécution.
    public static AdapterReconciliationPlan Plan(DesiredConfiguration? applied, DesiredConfiguration desired,
        ObservedState inventory, ImmutableArray<ActiveAdapterSession> activeSessions, bool disconnectBeforeApply,
        MachineScope expectedScope, ImmutableArray<ManagedAdapter> resourceCandidates = default)
    {
        ManagedValidation.CompareRevision(applied, desired, expectedScope);
        ManagedValidation.Validate(inventory, expectedScope);
        if (inventory.DesiredRevision != desired.Revision || inventory.AppliedRevision != applied?.Revision ||
            activeSessions.IsDefault)
            throw new InvalidDataException("Instantané de rapprochement incohérent.");

        var previous = applied?.Adapters.ToDictionary(adapter => adapter.Id) ?? [];
        var next = desired.Adapters.ToDictionary(adapter => adapter.Id);
        if (!resourceCandidates.IsDefault)
        {
            ManagedValidation.ValidateResourceCandidates(resourceCandidates, desired.Revision);
            foreach (var candidate in resourceCandidates)
            {
                var configured = previous.GetValueOrDefault(candidate.Id) ?? next.GetValueOrDefault(candidate.Id);
                if (configured is not null && (configured.Kind != candidate.Kind || configured.Generation != candidate.Generation || configured.MacHex != candidate.MacHex))
                    throw new InvalidDataException("Ressource en attente liée à une autre génération ou à un autre type.");
                previous.TryAdd(candidate.Id, candidate);
            }
        }
        var known = previous.Values.Concat(next.Values.Where(adapter => !previous.ContainsKey(adapter.Id)))
            .ToDictionary(adapter => adapter.Id);
        var observations = inventory.Adapters.ToDictionary(adapter => adapter.AdapterId);
        if (observations.Count != known.Count || known.Values.Any(adapter =>
            !observations.TryGetValue(adapter.Id, out var observation) ||
            observation.AdapterGeneration != adapter.Generation || observation.Status == AdapterStatus.Unavailable))
            throw new InvalidOperationException("Inventaire des cartes administrées incomplet ou indisponible.");

        var changes = ImmutableArray.CreateBuilder<AdapterChange>();
        foreach (var adapter in previous.Values)
        {
            var observation = observations[adapter.Id];
            if (!next.ContainsKey(adapter.Id) && observation.Status == AdapterStatus.Present)
                changes.Add(new(AdapterChangeKind.Remove, adapter, observation.WindowsInterfaceId));
        }

        var retainedNames = observations.Values
            .Where(observation => next.ContainsKey(observation.AdapterId) && observation.Status == AdapterStatus.Present)
            .ToLookup(observation => observation.WindowsName!, StringComparer.OrdinalIgnoreCase);
        foreach (var adapter in desired.Adapters)
        {
            var observation = observations[adapter.Id];
            if (retainedNames[adapter.Name].Any(owner => owner.AdapterId != adapter.Id))
                throw new InvalidOperationException("Nom déjà utilisé par une autre carte administrée.");
            if (observation.Status == AdapterStatus.Missing)
                changes.Add(new(AdapterChangeKind.Create, adapter, null));
            else if (!string.Equals(observation.WindowsName, adapter.Name, StringComparison.Ordinal))
                changes.Add(new(AdapterChangeKind.Rename, adapter, observation.WindowsInterfaceId));
        }

        var changedCards = changes.Select(change => change.Adapter.Id).ToHashSet();
        var currentProfiles = applied?.Profiles.ToDictionary(profile => profile.Id) ?? [];
        var nextProfiles = desired.Profiles.ToDictionary(profile => profile.Id);
        var claimed = new HashSet<Guid>();
        var sessionIds = new HashSet<Guid>();
        var disconnect = ImmutableArray.CreateBuilder<ActiveAdapterSession>();
        foreach (var session in activeSessions)
        {
            if (session?.Target is not { } target || session.SessionId == Guid.Empty ||
                !claimed.Add(target.AdapterId) || !sessionIds.Add(session.SessionId) ||
                !previous.TryGetValue(target.AdapterId, out var adapter) || adapter.Generation != target.AdapterGeneration ||
                !currentProfiles.TryGetValue(target.ProfileId, out var profile) || profile.AdapterId != target.AdapterId)
                throw new InvalidDataException("Réservation de session incohérente.");

            if (changedCards.Contains(target.AdapterId) || !next.ContainsKey(target.AdapterId) ||
                !nextProfiles.TryGetValue(profile.Id, out var updated) || !SameConnection(profile, updated))
                disconnect.Add(session);
        }

        if (disconnect.Count != 0 && !disconnectBeforeApply)
            throw new InvalidOperationException("Déconnecter les sessions concernées avant d’appliquer.");

        return new(disconnect.ToImmutable(), changes.ToImmutable());
    }

    private static bool SameConnection(MachineProfile previous, MachineProfile next) =>
        previous.AdapterId == next.AdapterId && previous.Kind == next.Kind &&
        previous.AccessProfileId == next.AccessProfileId && previous.DefaultTrafficMode == next.DefaultTrafficMode &&
        previous.AllowedTrafficModes.ToHashSet().SetEquals(next.AllowedTrafficModes) &&
        previous.Network.AddressMode == next.Network.AddressMode &&
        previous.Network.Addresses.SequenceEqual(next.Network.Addresses) &&
        previous.Network.Routes.SequenceEqual(next.Network.Routes) &&
        previous.Network.DnsServers.SequenceEqual(next.Network.DnsServers);
}
