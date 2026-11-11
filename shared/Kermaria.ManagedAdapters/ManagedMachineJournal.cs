using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;

namespace Kermaria.ManagedAdapters;

public sealed record JournaledOperation(ManagedOperation Operation, OperationResult Result,
    DesiredConfiguration? Configuration);

public sealed record MachineJournalState(int Version, MachineScope Scope, DesiredConfiguration? Desired,
    DesiredConfiguration? Applied, ImmutableArray<Guid> RetiredAdapters, ImmutableArray<JournaledOperation> Operations,
    ObservedState? LastObservation = null, DateTimeOffset? LastObservationReceivedAt = null,
    ImmutableDictionary<Guid, TrafficMode>? UserTrafficModes = null, LocalOverrideState? LocalOverride = null,
    ImmutableDictionary<Guid, Guid>? SelectedAdapters = null, ImmutableArray<ManagedAdapter>? UnreconciledAdapters = null)
{
    public ImmutableArray<ManagedAdapter> KnownAdapters() =>
        [.. (Applied?.Adapters ?? []).Concat(UnreconciledAdapters ?? []).DistinctBy(adapter => adapter.Id)];

    public DesiredConfiguration? EffectiveApplied() => Applied is { } applied ? ApplySelections(applied, SelectedAdapters) : null;

    internal static DesiredConfiguration ApplySelections(DesiredConfiguration configuration, ImmutableDictionary<Guid, Guid>? selections) =>
        selections is { Count: > 0 } ? configuration with
        {
            Profiles = [.. configuration.Profiles.Select(profile => selections.TryGetValue(profile.Id, out var adapter)
                ? profile with { AdapterId = adapter } : profile)]
        } : configuration;
}

public sealed record OperationReceipt(OperationResult Result, bool MayStart);

public sealed class ManagedMachineJournal : IDisposable
{
    private const int MaxJournalBytes = 8 * 1024 * 1024;
    private const int MaxOperations = 4096;
    private const int MaxRetiredAdapters = 4096;
    private readonly object gate = new();
    private readonly string directory;
    private readonly string path;
    private readonly MachineScope scope;
    private readonly Action<string> checkDirectory;
    private readonly Action<string> checkFile;
    private readonly FileStream fileLock;
    private MachineJournalState state;
    private byte[]? hash;
    private int channelRunning;
    private bool disposed;
    private bool poisoned;

    // The caller supplies its production ACL and local-path checks. Initialization is an explicit provisioning action.
    public ManagedMachineJournal(string directory, MachineScope scope, Action<string> checkDirectory,
        Action<string> checkFile, bool initialize = false)
    {
        if (!Path.IsPathFullyQualified(directory))
            throw new ArgumentException("Chemin de journal absolu requis.", nameof(directory));
        ManagedValidation.Validate(new Enrollment(ManagedValidation.Version, scope, 1, EnrollmentStatus.Pending), scope);
        this.directory = directory;
        this.scope = scope;
        this.checkDirectory = checkDirectory ?? throw new ArgumentNullException(nameof(checkDirectory));
        this.checkFile = checkFile ?? throw new ArgumentNullException(nameof(checkFile));
        path = Path.Combine(directory, "managed-machine.json");
        var lockPath = Path.Combine(directory, "managed-machine.lock");

        checkDirectory(directory);
        if (File.Exists(lockPath))
            checkFile(lockPath);
        fileLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            checkFile(lockPath);
            if (File.Exists(path))
            {
                var bytes = ReadBytes();
                state = JsonSerializer.Deserialize<MachineJournalState>(bytes, ManagedJson.Options)
                    ?? throw new InvalidDataException("Journal machine absent.");
                ValidateState(state);
                hash = SHA256.HashData(bytes);
            }
            else
            {
                if (!initialize)
                    throw new InvalidDataException("Journal machine à provisionner.");
                state = new(ManagedValidation.Version, scope, null, null, [], []);
                Save(state);
            }
        }
        catch
        {
            fileLock.Dispose();
            throw;
        }
    }

    internal async Task RunChannelAsync(Func<Task> work)
    {
        if (Interlocked.CompareExchange(ref channelRunning, 1, 0) != 0)
            throw new InvalidOperationException("Un canal de gestion est déjà actif pour le poste.");

        try
        {
            await work();
        }
        finally
        {
            Volatile.Write(ref channelRunning, 0);
        }
    }

    public MachineJournalState Read()
    {
        lock (gate)
        {
            CheckReady();
            return state;
        }
    }

    public RevisionDecision AcceptConfiguration(DesiredConfiguration desired)
    {
        lock (gate)
        {
            CheckReady();
            _ = ManagedJson.WriteConfiguration(desired, scope);
            var decision = ManagedValidation.CompareRevision(state.Desired, desired, scope);
            if (decision == RevisionDecision.Duplicate)
                return decision;

            var retired = state.RetiredAdapters.ToHashSet();
            var current = desired.Adapters.Select(adapter => adapter.Id).ToHashSet();
            if (current.Overlaps(retired))
                throw new InvalidDataException("Réutilisation d’un identifiant de carte retiré.");
            if (state.Desired is { } previous)
                retired.UnionWith(previous.Adapters.Where(adapter => !current.Contains(adapter.Id)).Select(adapter => adapter.Id));

            var selected = state.UserTrafficModes;
            if (selected is not null)
            {
                if (!desired.Permissions.UseVpn || !desired.Permissions.SelectTrafficMode)
                    selected = null;
                else
                    selected = selected.Where(choice => desired.Profiles.Any(profile => profile.Id == choice.Key &&
                        profile.AllowedTrafficModes.Contains(choice.Value))).ToImmutableDictionary();
            }
            var local = state.LocalOverride;
            if (desired.OverridePolicy is { } overridePolicy)
            {
                local ??= new(null, 0, null, null, 0, 0, 0);
                if (overridePolicy.PasswordRevision < local.PasswordFloor ||
                    overridePolicy.RecoveryCodeRevision is long recovery && recovery < local.RecoveryFloor)
                    throw new InvalidDataException("Révision de vérificateur périmée.");
                local = local with { PasswordFloor = overridePolicy.PasswordRevision,
                    RecoveryFloor = overridePolicy.RecoveryCodeRevision ?? local.RecoveryFloor };
            }
            Save(state with { Desired = desired, RetiredAdapters = [.. retired.Order()], UserTrafficModes = selected,
                LocalOverride = local is null ? null : local with { Grant = null } });
            return decision;
        }
    }

    public void SelectAdapter(Guid profileId, Guid expectedAdapterId, Guid adapterId, long revision)
    {
        lock (gate)
        {
            CheckReady();
            if (state.Desired?.Revision != revision || state.Applied?.Revision != revision ||
                state.Applied.Permissions.ManageProfilesAndAssignments != true || state.Operations.Any(IsPending))
                throw new UnauthorizedAccessException("Affectation locale non autorisée ou révision en attente.");
            var profile = state.EffectiveApplied()!.Profiles.SingleOrDefault(item => item.Id == profileId);
            if (profile is null || profile.AdapterId != expectedAdapterId ||
                !state.Applied.Adapters.Any(adapter => adapter.Id == adapterId && adapter.Kind == profile.Kind))
                throw new InvalidDataException("Profil ou carte compatible modifié.");
            if (profile.AdapterId == adapterId)
                return;
            var selected = state.SelectedAdapters ?? ImmutableDictionary<Guid, Guid>.Empty;
            var central = state.Applied.Profiles.Single(item => item.Id == profileId);
            Save(state with { SelectedAdapters = adapterId == central.AdapterId
                ? selected.Remove(profileId) : selected.SetItem(profileId, adapterId) });
        }
    }

    public TrafficMode SelectTrafficMode(Guid profileId, TrafficMode mode, long revision)
    {
        lock (gate)
        {
            CheckReady();
            var desired = state.Desired ?? throw new InvalidOperationException("Configuration centrale manquante.");
            if (revision != desired.Revision || !desired.Permissions.UseVpn || !desired.Permissions.SelectTrafficMode)
                throw new UnauthorizedAccessException("Changement de mode de trafic non autorisé.");
            var profile = desired.Profiles.SingleOrDefault(profile => profile.Id == profileId);
            if (profile is null || !profile.AllowedTrafficModes.Contains(mode))
                throw new InvalidDataException("Mode de trafic non autorisé pour ce profil.");
            var modes = state.UserTrafficModes ?? ImmutableDictionary<Guid, TrafficMode>.Empty;
            if (!modes.TryGetValue(profileId, out var current) || current != mode)
                Save(state with { UserTrafficModes = modes.SetItem(profileId, mode) });
            return mode;
        }
    }

    public OverrideAttempt TryStartOverride(OverrideAction action, int? durationSeconds, string windowsSid,
        string reason, OverrideClock clock, Func<OverridePolicy, OverrideProof?> verify, Guid? profileId = null, long? expectedRevision = null, Guid? adapterId = null, NetworkSettings? network = null, TrafficMode? mode = null)
    {
        ArgumentNullException.ThrowIfNull(verify);
        ValidateClock(clock);
        lock (gate)
        {
            CheckReady();
            var desired = state.Desired ?? throw new InvalidOperationException("Configuration centrale manquante.");
            var policy = desired.OverridePolicy ?? throw new UnauthorizedAccessException("Dérogation désactivée.");
            if (!policy.AllowedActions.Contains(action) || !ValidOverrideIdentity(windowsSid, reason))
                throw new UnauthorizedAccessException("Action locale non autorisée.");
            if ((action == OverrideAction.UseProvisionedProfile) != (profileId is not null) ||
                (profileId is not null && (expectedRevision != desired.Revision || state.Applied?.Revision != desired.Revision ||
                    !state.Applied.Profiles.Any(profile => profile.Id == profileId) || state.Operations.Any(IsPending))))
                throw new InvalidDataException("Profil provisionné absent ou révision modifiée.");
            if (adapterId is Guid requested)
            {
                var effective = state.EffectiveApplied();
                var profile = effective?.Profiles.SingleOrDefault(item => item.Id == profileId);
                if (profile is null || !ManagedValidation.CanUseAlternateAdapter(desired) ||
                    !effective!.Adapters.Any(item => item.Id == requested && item.Kind == profile.Kind))
                    throw new UnauthorizedAccessException("Carte temporaire non autorisée ou incompatible.");
            }

            if (network is not null)
                ValidateOverrideNetwork(state.Applied, profileId, network);
            if (mode is TrafficMode requestedMode)
                ValidateOverrideMode(state.Applied, profileId, requestedMode);
            int duration = durationSeconds ?? policy.DefaultDurationSeconds;
            if (duration <= 0 || duration > policy.MaximumDurationSeconds)
                throw new InvalidDataException("Durée de dérogation interdite.");

            var local = state.LocalOverride ?? new(null, 0, null, null, 0, 0, 0);
            if (local.Grant is not null)
                throw new InvalidOperationException("Terminer la dérogation précédente avant une nouvelle demande.");
            if (local.LastAttemptAt > clock.UtcNow)
                throw new InvalidOperationException("Horloge de dérogation incohérente.");
            if (local.RetryAt > clock.UtcNow)
                return new(null, local.RetryAt);

            var proof = verify(policy);
            bool valid = proof switch
            {
                { Kind: OverrideCredentialKind.Password } => proof.Revision == policy.PasswordRevision,
                { Kind: OverrideCredentialKind.RecoveryCode } => proof.Revision == policy.RecoveryCodeRevision &&
                    proof.Revision > local.UsedRecoveryRevision,
                _ => false
            };
            if (!valid)
            {
                int failures = Math.Min(local.FailedAttempts + 1, 12);
                var retry = clock.UtcNow.AddSeconds(Math.Min(900, 1 << failures));
                Save(state with { LocalOverride = local with { Grant = null, FailedAttempts = failures,
                    RetryAt = retry, LastAttemptAt = clock.UtcNow } });
                return new(null, retry);
            }

            var grant = new LocalOverrideGrant(Guid.NewGuid(), action, desired.Revision, windowsSid, reason,
                clock.UtcNow.AddSeconds(duration), clock.ServiceEpoch,
                checked(clock.ElapsedTicks + TimeSpan.FromSeconds(duration).Ticks), profileId, adapterId, network, mode);
            long used = proof!.Kind == OverrideCredentialKind.RecoveryCode ? proof.Revision : local.UsedRecoveryRevision;
            Save(state with { LocalOverride = local with { Grant = grant, FailedAttempts = 0, RetryAt = null,
                LastAttemptAt = clock.UtcNow, UsedRecoveryRevision = used } });
            return new(grant, null);
        }
    }

    public OverrideTransition ReadOverride(OverrideClock clock) => UpdateOverride(clock, cancel: false);

    public OverrideTransition CancelOverride(OverrideClock clock) => UpdateOverride(clock, cancel: true);

    private OverrideTransition UpdateOverride(OverrideClock clock, bool cancel)
    {
        ValidateClock(clock);
        lock (gate)
        {
            CheckReady();
            if (state.LocalOverride is not { Grant: { } grant } local)
                return new(null, cancel ? state.Desired : null);
            if (!cancel && IsLive(grant, clock) && !(local.LastAttemptAt > clock.UtcNow))
                return new(grant, null);

            Save(state with { LocalOverride = local with { Grant = null } });
            return new(null, state.Desired);
        }
    }

    private static void ValidateClock(OverrideClock clock)
    {
        if (clock is null || clock.UtcNow == default || clock.ServiceEpoch == Guid.Empty || clock.ElapsedTicks < 0)
            throw new InvalidDataException("Horloge de dérogation indisponible.");
    }

    private static bool IsLive(LocalOverrideGrant grant, OverrideClock clock) =>
        grant.ServiceEpoch == clock.ServiceEpoch && grant.ExpiresAt > clock.UtcNow && grant.DeadlineTicks > clock.ElapsedTicks;

    private static bool ValidOverrideIdentity(string? sid, string? reason) =>
        sid is { Length: >= 7 and <= 184 } && sid.StartsWith("S-1-", StringComparison.Ordinal) &&
        sid.AsSpan(4).IndexOfAnyExcept("0123456789-") < 0 &&
        reason is { Length: > 0 and <= 256 } && reason == reason.Trim() && !reason.Any(char.IsControl);

    public bool RecordObservation(ObservedState observation, DateTimeOffset receivedAt)
    {
        lock (gate)
        {
            CheckReady();
            ManagedValidation.Validate(observation, scope);
            if (observation.DesiredRevision != state.Desired?.Revision)
                return false;
            if (state.LastObservationReceivedAt > receivedAt || receivedAt == default)
                throw new InvalidDataException("Date de réception d’observation incohérente.");
            ValidateObservation(observation, state);
            Save(state with { LastObservation = observation, LastObservationReceivedAt = receivedAt });
            return true;
        }
    }

    public OperationReceipt Begin(ManagedOperation operation, DateTimeOffset now, bool recordExpired = false, bool acceptStaleAssignment = false)
    {
        ArgumentNullException.ThrowIfNull(operation);
        lock (gate)
        {
            CheckReady();
            var existing = state.Operations.FirstOrDefault(entry => entry.Operation.Id == operation.Id);
            if (existing is not null)
            {
                if (existing.Operation != operation)
                    throw new InvalidDataException("Identifiant d’ordre déjà utilisé avec un autre contenu.");
                return new(existing.Result, false);
            }

            var desired = state.Desired ?? throw new InvalidOperationException("Configuration centrale manquante.");
            bool expired = recordExpired && operation.ExpiresAt <= now && operation.ExpiresAt > DateTimeOffset.MinValue;
            var last = state.LastObservation is { } observed &&
                observed.AppliedRevision == desired.Revision && observed.DesiredRevision == desired.Revision ? observed : null;
            var targets = acceptStaleAssignment ? desired : MachineJournalState.ApplySelections(desired, last?.SelectedAdapters);
            bool temporaryDisconnect = operation.Kind == OperationKind.Disconnect && operation.ExpectedSessionId is Guid expected &&
                last?.TemporarySessionId == expected &&
                last.Sessions is { } sessions && sessions.Any(session => session.Id == expected && session.Target == operation.Target);
            ManagedValidation.Validate(operation, targets, scope, expired ? operation.ExpiresAt.AddTicks(-1) : now,
                allowDelegatedTarget: acceptStaleAssignment, allowTemporaryDisconnect: acceptStaleAssignment || temporaryDisconnect);
            if (state.Operations.Any(IsPending))
                throw new InvalidOperationException("Un ordre attend encore son résultat.");
            if (operation.Kind != OperationKind.ApplyConfiguration && state.Applied?.Revision != desired.Revision)
                throw new InvalidOperationException("La configuration de l’ordre reste à appliquer.");

            var result = new OperationResult(operation.Version, scope, operation.Id, operation.ConfigurationRevision,
                expired ? OperationStatus.Failed : OperationStatus.Pending, now, expired ? "order_expired" : null);
            var entry = new JournaledOperation(operation, result,
                !expired && operation.Kind == OperationKind.ApplyConfiguration ? desired : null);
            var candidates = state.UnreconciledAdapters;
            if (!expired && operation.Kind == OperationKind.ApplyConfiguration)
            {
                candidates = [.. state.KnownAdapters().Concat(desired.Adapters).DistinctBy(adapter => adapter.Id)];
                ManagedValidation.ValidateResourceCandidates(candidates.Value, desired.Revision);
            }
            Save(state with { Operations = state.Operations.Add(entry), UnreconciledAdapters = candidates });
            return new(result, !expired);
        }
    }

    public OperationResult Complete(OperationResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        lock (gate)
        {
            CheckReady();
            var entry = state.Operations.FirstOrDefault(item => item.Operation.Id == result.OperationId)
                ?? throw new InvalidDataException("Résultat sans ordre réservé.");
            ManagedValidation.Validate(result, entry.Operation);
            if (!IsPending(entry))
            {
                if (entry.Result != result)
                    throw new InvalidDataException("Résultat final divergent.");
                return entry.Result;
            }

            if (result.Status == OperationStatus.Pending || result.ReportedAt < entry.Result.ReportedAt)
                throw new InvalidDataException("Transition d’ordre invalide.");
            var applied = result.Status == OperationStatus.Applied && entry.Configuration is not null
                ? entry.Configuration : state.Applied;
            var updated = entry with { Result = result, Configuration = null };
            bool changed = applied?.Revision != state.Applied?.Revision;
            bool reconciled = result.Status == OperationStatus.Applied && entry.Configuration is not null;
            Save(state with { Applied = applied, Operations = state.Operations.Replace(entry, updated),
                UnreconciledAdapters = reconciled ? null : state.UnreconciledAdapters,
                SelectedAdapters = changed ? null : state.SelectedAdapters,
                LastObservation = changed || reconciled ? null : state.LastObservation,
                LastObservationReceivedAt = changed || reconciled ? null : state.LastObservationReceivedAt });
            return result;
        }
    }

    private static bool IsPending(JournaledOperation entry) => entry.Result.Status == OperationStatus.Pending;

    private void ValidateState(MachineJournalState candidate)
    {
        if (candidate.Version != ManagedValidation.Version || candidate.Scope != scope ||
            candidate.RetiredAdapters.IsDefault || candidate.RetiredAdapters.Length > MaxRetiredAdapters ||
            candidate.RetiredAdapters.Any(id => id == Guid.Empty) ||
            candidate.RetiredAdapters.Distinct().Count() != candidate.RetiredAdapters.Length ||
            candidate.Operations.IsDefault || candidate.Operations.Length > MaxOperations)
            throw new InvalidDataException("Journal machine incohérent.");

        if (candidate.Desired is { } desired)
        {
            ManagedValidation.Validate(desired, scope);
            if (desired.Adapters.Any(adapter => candidate.RetiredAdapters.Contains(adapter.Id)))
                throw new InvalidDataException("Carte retirée présente dans la configuration.");
        }
        if (candidate.Applied is { } applied)
        {
            ManagedValidation.Validate(applied, scope);
            if (candidate.Desired is null || applied.Revision > candidate.Desired.Revision)
                throw new InvalidDataException("Révision appliquée incohérente.");
        }

        if ((candidate.LastObservation is null) != (candidate.LastObservationReceivedAt is null) ||
            candidate.LastObservationReceivedAt == default(DateTimeOffset))
            throw new InvalidDataException("Réception d’observation incohérente.");
        if (candidate.LastObservation is { } observation)
        {
            ManagedValidation.Validate(observation, scope);
            if (observation.DesiredRevision > candidate.Desired?.Revision || candidate.Desired is null)
                throw new InvalidDataException("Révision observée incohérente.");
            if (observation.DesiredRevision == candidate.Desired.Revision)
                ValidateObservation(observation, candidate);
        }

        ValidateSelections(candidate.Applied, candidate.SelectedAdapters);
        if (candidate.UnreconciledAdapters is { } resources)
        {
            ManagedValidation.ValidateResourceCandidates(resources, candidate.Desired?.Revision ?? 0);
            if (resources.Any(resource => (candidate.Applied?.Adapters ?? []).Concat(candidate.Desired?.Adapters ?? [])
                .Any(adapter => adapter.Id == resource.Id &&
                    (adapter.Kind != resource.Kind || adapter.Generation != resource.Generation))))
                throw new InvalidDataException("Identité de ressource native divergente.");
        }

        if (candidate.UserTrafficModes is { Count: > 0 } modes &&
            (candidate.Desired is not { Permissions.UseVpn: true, Permissions.SelectTrafficMode: true } policy ||
            modes.Any(choice => !policy.Profiles.Any(profile => profile.Id == choice.Key &&
                profile.AllowedTrafficModes.Contains(choice.Value)))))
            throw new InvalidDataException("Choix de trafic non autorisé dans le journal.");

        if (candidate.LocalOverride is { } local)
        {
            if (local.FailedAttempts is < 0 or > 12 || local.UsedRecoveryRevision < 0 ||
                local.PasswordFloor < 0 || local.RecoveryFloor < local.UsedRecoveryRevision ||
                (local.FailedAttempts == 0) != (local.RetryAt is null) ||
                (local.RetryAt is not null && (local.LastAttemptAt is null || local.RetryAt <= local.LastAttemptAt)))
                throw new InvalidDataException("Historique de dérogation incohérent.");
            if (local.Grant is { } grant && (candidate.Desired?.OverridePolicy is not { } activePolicy ||
                candidate.Desired.Revision != grant.ConfigurationRevision || !activePolicy.AllowedActions.Contains(grant.Action) ||
                grant.Id == Guid.Empty || grant.ServiceEpoch == Guid.Empty || grant.DeadlineTicks <= 0 ||
                (grant.AdapterId is Guid temporaryAdapter && (grant.ProfileId is null ||
                    !ManagedValidation.CanUseAlternateAdapter(candidate.Desired) ||
                    !candidate.Desired.Profiles.Any(profile => profile.Id == grant.ProfileId &&
                        candidate.Desired.Adapters.Any(adapter => adapter.Id == temporaryAdapter && adapter.Kind == profile.Kind)))) ||
                (grant.Action == OverrideAction.UseProvisionedProfile) != (grant.ProfileId is not null) ||
                (grant.ProfileId is not null && (candidate.Applied?.Revision != grant.ConfigurationRevision ||
                    !candidate.Applied.Profiles.Any(profile => profile.Id == grant.ProfileId))) ||
                local.LastAttemptAt is null || grant.ExpiresAt <= local.LastAttemptAt || !ValidOverrideIdentity(grant.WindowsSid, grant.Reason)))
                throw new InvalidDataException("Dérogation journalisée incohérente.");
            if (local.Grant is { Network: { } overrideNetwork } networkGrant)
                ValidateOverrideNetwork(candidate.Applied, networkGrant.ProfileId, overrideNetwork);
            if (local.Grant is { Mode: TrafficMode overrideMode } modeGrant)
                ValidateOverrideMode(candidate.Applied, modeGrant.ProfileId, overrideMode);
        }

        var ids = new HashSet<Guid>();
        var pending = false;
        foreach (var entry in candidate.Operations)
        {
            if (entry?.Operation is not { } operation || !ids.Add(operation.Id) || operation.Scope != scope ||
                operation.Version != ManagedValidation.Version || !Enum.IsDefined(operation.Kind) ||
                candidate.Desired is null || operation.ConfigurationRevision > candidate.Desired.Revision)
                throw new InvalidDataException("Ordre journalisé incohérent.");
            ManagedValidation.Validate(entry.Result, operation);
            if (IsPending(entry))
            {
                if (pending)
                    throw new InvalidDataException("Plusieurs ordres journalisés attendent un résultat.");
                pending = true;
            }
            if (entry.Configuration is { } configuration)
            {
                ManagedValidation.Validate(operation, configuration, scope, DateTimeOffset.MinValue);
                if (!IsPending(entry) || operation.Kind != OperationKind.ApplyConfiguration)
                    throw new InvalidDataException("Instantané d’application inattendu.");
            }
            else if (IsPending(entry) && operation.Kind == OperationKind.ApplyConfiguration)
                throw new InvalidDataException("Instantané d’application manquant.");
        }
    }

    private static void ValidateObservation(ObservedState observation, MachineJournalState current)
    {
        var desired = current.Desired ?? throw new InvalidDataException("Configuration observée manquante.");
        var known = desired.Adapters.Concat(current.KnownAdapters());
        if (observation.Adapters.Any(adapter => !known.Any(item =>
            item.Id == adapter.AdapterId && item.Generation == adapter.AdapterGeneration)))
            throw new InvalidDataException("Observation liée à une autre carte ou génération.");
        var applied = current.Applied?.Revision == observation.AppliedRevision ? current.Applied : null;
        ValidateSelections(applied, observation.SelectedAdapters);
        var effective = applied is null ? null : MachineJournalState.ApplySelections(applied, observation.SelectedAdapters);
        var profiles = desired.Profiles.Concat(effective?.Profiles ?? []);
        if (observation.Sessions is { } sessions && sessions.Any(session =>
            !known.Any(adapter => adapter.Id == session.Target.AdapterId && adapter.Generation == session.Target.AdapterGeneration) ||
            (session.Id == observation.TemporarySessionId
                ? effective is null || effective.OverridePolicy?.AllowedActions.Contains(OverrideAction.UseProvisionedProfile) != true ||
                    !ManagedValidation.MatchesTemporaryTarget(effective, session.Target)
                : !profiles.Any(profile => profile.Id == session.Target.ProfileId && profile.AdapterId == session.Target.AdapterId))))
            throw new InvalidDataException("Observation liée à une session inconnue.");
        if (observation.SelectedTrafficModes is { } modes && modes.Any(choice =>
            !desired.Profiles.Any(profile => profile.Id == choice.Key && profile.AllowedTrafficModes.Contains(choice.Value))))
            throw new InvalidDataException("Mode de trafic observé incompatible.");
    }

    private static void ValidateOverrideMode(DesiredConfiguration? configuration, Guid? profileId, TrafficMode mode)
    {
        if (configuration?.OverridePolicy?.AllowedActions.Contains(OverrideAction.ChangeTrafficMode) != true ||
            !configuration.Profiles.Any(profile => profile.Id == profileId && profile.AllowedTrafficModes.Contains(mode)))
            throw new UnauthorizedAccessException("Mode de trafic temporaire non autorisé.");
    }

    private static void ValidateOverrideNetwork(DesiredConfiguration? configuration, Guid? profileId, NetworkSettings network)
    {
        var profile = configuration?.Profiles.SingleOrDefault(item => item.Id == profileId);
        if (profile is null || configuration!.OverridePolicy?.AllowedActions.Contains(OverrideAction.ChangeNetworkSettings) != true ||
            network.AddressMode != profile.Network.AddressMode || !network.Addresses.SequenceEqual(profile.Network.Addresses))
            throw new UnauthorizedAccessException("Paramètres réseau temporaires non autorisés.");

        ManagedValidation.Validate(configuration with
        {
            Profiles = [.. configuration.Profiles.Select(item => item.Id == profileId ? item with { Network = network } : item)]
        }, configuration.Scope);
    }

    private static void ValidateSelections(DesiredConfiguration? configuration, ImmutableDictionary<Guid, Guid>? selections)
    {
        if (selections is not { Count: > 0 })
            return;
        if (configuration is null || !configuration.Permissions.ManageProfilesAndAssignments ||
            selections.Count > configuration.Profiles.Length || selections.Any(choice =>
                !configuration.Profiles.Any(profile => profile.Id == choice.Key && configuration.Adapters.Any(adapter =>
                    adapter.Id == choice.Value && adapter.Kind == profile.Kind))))
            throw new InvalidDataException("Affectations locales sans délégation ou incompatibles.");
    }

    private byte[] ReadBytes()
    {
        checkDirectory(directory);
        checkFile(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is <= 0 or > MaxJournalBytes)
            throw new InvalidDataException("Taille de journal machine invalide.");
        var data = new byte[(int)stream.Length];
        stream.ReadExactly(data);
        return data;
    }

    private void CheckReady()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (poisoned || hash is null || !CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(ReadBytes())))
            throw new InvalidDataException("Journal machine à rouvrir ou modifié hors processus.");
    }

    private void Save(MachineJournalState next)
    {
        ValidateState(next);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(next, ManagedJson.Options);
        if (bytes.Length > MaxJournalBytes)
            throw new InvalidDataException("Journal machine saturé.");
        var temp = Path.Combine(directory, ".managed-machine-" + Guid.NewGuid().ToString("N"));
        try
        {
            checkDirectory(directory);
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 4096, FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            checkFile(temp);
            if (hash is not null)
                CheckReady();
            File.Move(temp, path, overwrite: hash is not null);
            hash = SHA256.HashData(bytes);
            state = next;
        }
        catch
        {
            poisoned = true;
            throw;
        }
        finally
        {
            if (File.Exists(temp))
                File.Delete(temp);
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed)
                return;
            disposed = true;
            fileLock.Dispose();
        }
    }
}
