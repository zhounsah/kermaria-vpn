using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text.Json;

namespace Kermaria.ManagedAdapters;

public sealed record JournaledOperation(ManagedOperation Operation, OperationResult Result,
    DesiredConfiguration? Configuration);

public sealed record MachineJournalState(int Version, MachineScope Scope, DesiredConfiguration? Desired,
    DesiredConfiguration? Applied, ImmutableArray<Guid> RetiredAdapters, ImmutableArray<JournaledOperation> Operations,
    ObservedState? LastObservation = null, DateTimeOffset? LastObservationReceivedAt = null,
    ImmutableDictionary<Guid, TrafficMode>? UserTrafficModes = null);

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
            Save(state with { Desired = desired, RetiredAdapters = [.. retired.Order()], UserTrafficModes = selected });
            return decision;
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

    public OperationReceipt Begin(ManagedOperation operation, DateTimeOffset now, bool recordExpired = false)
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
            ManagedValidation.Validate(operation, desired, scope, expired ? operation.ExpiresAt.AddTicks(-1) : now);
            if (state.Operations.Any(IsPending))
                throw new InvalidOperationException("Un ordre attend encore son résultat.");
            if (operation.Kind != OperationKind.ApplyConfiguration && state.Applied?.Revision != desired.Revision)
                throw new InvalidOperationException("La configuration de l’ordre reste à appliquer.");

            var result = new OperationResult(operation.Version, scope, operation.Id, operation.ConfigurationRevision,
                expired ? OperationStatus.Failed : OperationStatus.Pending, now, expired ? "order_expired" : null);
            var entry = new JournaledOperation(operation, result,
                !expired && operation.Kind == OperationKind.ApplyConfiguration ? desired : null);
            Save(state with { Operations = state.Operations.Add(entry) });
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
            Save(state with { Applied = applied, Operations = state.Operations.Replace(entry, updated),
                LastObservation = changed ? null : state.LastObservation,
                LastObservationReceivedAt = changed ? null : state.LastObservationReceivedAt });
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

        if (candidate.UserTrafficModes is { Count: > 0 } modes &&
            (candidate.Desired is not { Permissions.UseVpn: true, Permissions.SelectTrafficMode: true } policy ||
            modes.Any(choice => !policy.Profiles.Any(profile => profile.Id == choice.Key &&
                profile.AllowedTrafficModes.Contains(choice.Value)))))
            throw new InvalidDataException("Choix de trafic non autorisé dans le journal.");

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
        var known = desired.Adapters.Concat(current.Applied?.Adapters ?? []);
        if (observation.Adapters.Any(adapter => !known.Any(item =>
            item.Id == adapter.AdapterId && item.Generation == adapter.AdapterGeneration)))
            throw new InvalidDataException("Observation liée à une autre carte ou génération.");
        var profiles = desired.Profiles.Concat(current.Applied?.Profiles ?? []);
        if (observation.Sessions is { } sessions && sessions.Any(session =>
            !known.Any(adapter => adapter.Id == session.Target.AdapterId && adapter.Generation == session.Target.AdapterGeneration) ||
            !profiles.Any(profile => profile.Id == session.Target.ProfileId && profile.AdapterId == session.Target.AdapterId)))
            throw new InvalidDataException("Observation liée à une session inconnue.");
        if (observation.SelectedTrafficModes is { } modes && modes.Any(choice =>
            !desired.Profiles.Any(profile => profile.Id == choice.Key && profile.AllowedTrafficModes.Contains(choice.Value))))
            throw new InvalidDataException("Mode de trafic observé incompatible.");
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
