using System.Net.WebSockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ManagedAdapters;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal static partial class ManagedAdapterService
{
    private sealed record Settings(string Schema, MachineScope Scope, string Endpoint,
        string ServerCertificateSha256, string ClientCertificateSha256, Guid? LabGuestSmbiosUuid = null, ManagedEthernetBinding[]? LabEthernetBindings = null);

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

    private static Func<CancellationToken, Task<ManagedAdapterInventory>>? localInventory;
    private static Func<CancellationToken, Task<bool>>? drainSessions;
    private static LocalOverrideActions? overrideActions;
    private static Func<ManagedAssignmentInput, CancellationToken, Task<string>>? assignAdapter;
    private static Func<ManagedTrafficModeInput, CancellationToken, Task<string>>? selectTrafficMode;
    private sealed record LocalOverrideActions(Func<ManagedOverrideInput, string, CancellationToken, Task<ManagedOverrideReply>> Suspend,
        Func<ManagedOverrideInput, string, CancellationToken, Task<ManagedOverrideReply>> ConnectProfile,
        Func<CancellationToken, Task<ManagedOverrideReply>> Cancel);
    private static int nativeLifecycleEnabled;
    internal static bool IsConfigured => File.Exists(SettingsPath);
    private static Func<CancellationToken, Task<ManagedLocalView>>? localView;
    private static Func<string, string?, string?, CancellationToken, Task<string>>? localCommand;
    internal static Task<ManagedLocalView> LocalViewAsync(CancellationToken stop) =>
        Volatile.Read(ref localView)?.Invoke(stop) ?? Task.FromResult(new ManagedLocalView("Faulted", []));
    internal static Task<string> LocalCommandAsync(string operation, string? profileId, string? protocol, CancellationToken stop) =>
        Volatile.Read(ref localCommand)?.Invoke(operation, profileId, protocol, stop) ?? Task.FromResult("conflict");
    internal static bool NativeLifecycleEnabled => Volatile.Read(ref nativeLifecycleEnabled) != 0;

    private static string DirectoryPath => Path.Combine(L3ActiveProfiles.DirectoryPath, "ManagedAdapters");
    private static string SettingsPath => Path.Combine(DirectoryPath, "managed-channel.json");

    internal static void Initialize()
    {
        var settings = Load();
        using var journal = new ManagedMachineJournal(DirectoryPath, settings.Scope, CheckDirectory, CheckFile, initialize: true);
    }

    internal static void RefreshEthernetBinding(PilotMiniport port, string organization)
    {
        var settings = Load();
        if (settings.Scope.OrganizationId != organization || settings.LabGuestSmbiosUuid is not Guid guest)
            throw new InvalidDataException("Canal LAB_ONLY d’une autre organisation ou sans UUID.");
        L3ServiceLab.ValidateCurrentGuest(guest);
        var configured = settings.LabEthernetBindings ?? [];
        var matching = configured.Where(item => item.InstanceHex.Equals(port.InstanceHex, StringComparison.OrdinalIgnoreCase) &&
            item.MacHex.Equals(port.MacHex, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matching.Length != 1) throw new InvalidDataException("Rattachement Ethernet absent ou ambigu.");
        var prior = matching[0];
        if (prior.CreatePackage is not null && port.PnpId != ManagedEthernetPnP.ManagedInstance(prior.AdapterId))
            throw new InvalidDataException("Le nouveau nœud ne correspond pas à l’identité logique administrée.");
        var replacement = prior with { PnpInstanceId = port.PnpId,
            WindowsInterfaceId = prior.CreatePackage is null ? port.InterfaceGuid : null };
        var bindings = configured.Select(item => item.AdapterId == prior.AdapterId ? replacement : item).ToArray();
        _ = new ManagedEthernetLab(bindings);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(settings with { LabEthernetBindings = bindings }, Json);
        if (bytes.Length > 8192) throw new InvalidDataException("Configuration du canal réenrôlé trop volumineuse.");
        string temporary = Path.Combine(DirectoryPath, ".reenrollment-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { stream.Write(bytes); stream.Flush(true); }
            CheckFile(temporary);
            File.Move(temporary, SettingsPath, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    internal static async Task RunIfConfiguredAsync(Action<string> audit, CancellationToken stop)
    {
        try
        {
            while (!File.Exists(SettingsPath))
                await Task.Delay(TimeSpan.FromSeconds(1), stop);
            var initial = Load();
            using var journal = new ManagedMachineJournal(DirectoryPath, initial.Scope, CheckDirectory, CheckFile);
            using var native = initial.LabGuestSmbiosUuid is Guid guestUuid
                ? new ManagedWintunExecutor(journal, initial.Scope, guestUuid, new(initial.LabEthernetBindings), audit) : null;
            if (initial.LabGuestSmbiosUuid is Guid expectedGuest)
                L3ServiceLab.ValidateCurrentGuest(expectedGuest);
            Volatile.Write(ref nativeLifecycleEnabled, native is null ? 0 : 1);
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
            var restoring = native?.RestoreAsync(audit, lifetime.Token);
            var vault = new ManagedOverrideVault(DirectoryPath, initial.Scope, CheckDirectory, CheckFile);
            IManagedOperationExecutor executor = native is null ? new UnavailableExecutor() : native;
            var worker = new ManagedChannelWorker(journal, executor, TimeProvider.System,
                native is null ? null : native.ObserveAsync, vault.Store, native is null ? null : native.CancelProfileOnCentralRevision);
            Volatile.Write(ref localInventory, token => ReadInventoryAsync(journal, worker, token));
            if (native is not null)
            {
                Volatile.Write(ref localView, native.LocalViewAsync);
                Volatile.Write(ref localCommand, native.LocalCommandAsync);
                Volatile.Write(ref drainSessions, native.DrainSessionsAsync);
                Volatile.Write(ref assignAdapter, native.AssignAdapterAsync);
                Volatile.Write(ref selectTrafficMode, native.SelectTrafficModeAsync);
                Volatile.Write(ref overrideActions, new LocalOverrideActions(
                    (input, sid, token) => native.SuspendAsync(vault, input, sid, token),
                    (input, sid, token) => native.ConnectProfileOverrideAsync(vault, input, sid, token),
                    native.CancelOverrideAsync));
            }
            try
            {
                var channel = ConnectUntilStoppedAsync(initial, worker, audit, lifetime.Token);
                if (restoring is not null && await Task.WhenAny(channel, restoring) == restoring && !lifetime.IsCancellationRequested)
                {
                    audit("native_restore_stopped");
                    await lifetime.CancelAsync();
                    await restoring;
                    throw new InvalidOperationException("Rapprochement natif arrêté prématurément.");
                }
                await channel;
            }
            finally
            {
                Volatile.Write(ref localView, null);
                Volatile.Write(ref localCommand, null);
                Volatile.Write(ref localInventory, null);
                Volatile.Write(ref drainSessions, null);
                Volatile.Write(ref assignAdapter, null);
                Volatile.Write(ref selectTrafficMode, null);
                Volatile.Write(ref overrideActions, null);
                await lifetime.CancelAsync();
                if (restoring is not null)
                {
                    try { await restoring; }
                    catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
                    finally { await native!.StopSessionsAsync(); }
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception error) when (ChannelError(error)) { audit("channel_unavailable"); }
        finally { Volatile.Write(ref nativeLifecycleEnabled, 0); }
    }

    private static async Task ConnectUntilStoppedAsync(Settings initial, ManagedChannelWorker worker,
        Action<string> audit, CancellationToken stop)
    {
        var supervisor = new ManagedChannelSupervisor(async (established, token) =>
            {
                var settings = Load();
                if (settings.Scope != initial.Scope || settings.LabGuestSmbiosUuid != initial.LabGuestSmbiosUuid ||
                    !(settings.LabEthernetBindings ?? []).SequenceEqual(initial.LabEthernetBindings ?? []))
                    throw new InvalidDataException("Périmètre machine modifié depuis le démarrage.");
                using var certificate = LabServiceCertificates.Find(StoreName.My, Hash(settings.ClientCertificateSha256),
                    requirePrivateKey: true);
                var client = new ManagedChannelClient(worker);
                await client.ConnectAsync(new Uri(settings.Endpoint, UriKind.Absolute), certificate,
                    Hash(settings.ServerCertificateSha256), token, established);
            }, ChannelError, item => audit($"channel_{item.State} attempt={item.Attempt} failures={item.ConsecutiveFailures} reason={item.Reason} delay_ms={item.DelayMilliseconds}"));
        await supervisor.RunAsync(stop);
    }

    internal static Task<bool> DrainForMaintenanceAsync(CancellationToken stop) =>
        Volatile.Read(ref drainSessions)?.Invoke(stop) ?? Task.FromResult(!NativeLifecycleEnabled);

    internal static Task<string> SelectTrafficModeLocallyAsync(ManagedTrafficModeInput input, CancellationToken stop) =>
        Volatile.Read(ref selectTrafficMode)?.Invoke(input, stop) ?? Task.FromResult("mode_refused");

    internal static Task<string> AssignLocallyAsync(ManagedAssignmentInput input, CancellationToken stop) =>
        Volatile.Read(ref assignAdapter)?.Invoke(input, stop) ?? Task.FromResult("assignment_refused");

    internal static Task<ManagedOverrideReply> SuspendLocallyAsync(ManagedOverrideInput input, string sid, CancellationToken stop) =>
        Volatile.Read(ref overrideActions)?.Suspend(input, sid, stop) ?? Task.FromResult(new ManagedOverrideReply("unavailable"));

    internal static Task<ManagedOverrideReply> ConnectProfileLocallyAsync(ManagedOverrideInput input, string sid, CancellationToken stop) =>
        Volatile.Read(ref overrideActions)?.ConnectProfile(input, sid, stop) ?? Task.FromResult(new ManagedOverrideReply("unavailable"));

    internal static Task<ManagedOverrideReply> CancelLocallyAsync(CancellationToken stop) =>
        Volatile.Read(ref overrideActions)?.Cancel(stop) ?? Task.FromResult(new ManagedOverrideReply("unavailable"));

    internal static async Task<ManagedAdapterInventory> LocalInventoryAsync(CancellationToken stop)
    {
        var reader = Volatile.Read(ref localInventory);
        if (reader is null)
            return new(File.Exists(SettingsPath) ? "unavailable" : "unconfigured", null, []);
        try { return await reader(stop); }
        catch (Exception error) when (ChannelError(error)) { return new("unavailable", null, []); }
    }

    private static async Task<ManagedAdapterInventory> ReadInventoryAsync(ManagedMachineJournal journal,
        ManagedChannelWorker worker, CancellationToken stop)
    {
        var state = journal.Read();
        if (state.Desired is not { } desired)
            return new("awaiting_configuration", null, []);
        var observed = await worker.ReadObservationAsync(state, stop);
        var indexed = observed.Adapters.ToDictionary(adapter => adapter.AdapterId);
        var sessions = observed.Sessions?.ToDictionary(session => session.Target.AdapterId);
        var effective = state.EffectiveApplied();
        var displayedProfiles = effective?.Revision == desired.Revision ? effective!.Profiles : desired.Profiles;
        var cards = desired.Adapters.Select(adapter =>
        {
            indexed.TryGetValue(adapter.Id, out var native);
            return new ManagedAdapterRow(adapter.Name, adapter.Kind.ToString(), native?.Status.ToString() ?? "Unavailable",
                native?.Addresses.ToArray() ?? [],
                displayedProfiles.Where(profile => profile.AdapterId == adapter.Id).Select(profile => profile.Name).ToArray(),
                sessions?.GetValueOrDefault(adapter.Id)?.Phase.ToString());
        }).ToArray();
        var pendingRetirement = state.KnownAdapters().Where(adapter => desired.Adapters.All(current => current.Id != adapter.Id))
            .Select(adapter =>
            {
                indexed.TryGetValue(adapter.Id, out var native);
                return new ManagedAdapterRow(adapter.Name, adapter.Kind.ToString(), native?.Status.ToString() ?? "Unavailable",
                    native?.Addresses.ToArray() ?? [], []);
            }).ToArray();
        bool canSuspend = NativeLifecycleEnabled && desired.OverridePolicy?.AllowedActions.Contains(OverrideAction.SuspendConnection) == true;
        var assignments = NativeLifecycleEnabled && effective?.Revision == desired.Revision && desired.Permissions.ManageProfilesAndAssignments
            ? effective!.Profiles.Select(profile => new ManagedProfileAssignment(profile.Id, profile.Name, profile.Kind.ToString(),
                profile.AdapterId, sessions?.Values.SingleOrDefault(session => session.Target.ProfileId == profile.Id)?.Id)).ToArray()
            : null;
        var assignmentCards = assignments is null ? null : effective!.Adapters.Select(adapter =>
            new ManagedAssignmentChoice(adapter.Id, adapter.Name, adapter.Kind.ToString(),
                indexed.GetValueOrDefault(adapter.Id)?.Status == AdapterStatus.Present)).ToArray();
        var overrideCards = NativeLifecycleEnabled && effective?.Revision == desired.Revision &&
            desired.OverridePolicy?.AllowedActions.Contains(OverrideAction.UseProvisionedProfile) == true
            ? effective!.Adapters.Where(adapter => indexed.GetValueOrDefault(adapter.Id)?.Status == AdapterStatus.Present &&
                sessions?.ContainsKey(adapter.Id) != true).Select(adapter =>
                    new ManagedAssignmentChoice(adapter.Id, adapter.Name, adapter.Kind.ToString(), true)).ToArray()
            : null;
        bool canChooseAlternate = desired.OverridePolicy?.AllowedActions.Contains(OverrideAction.AssignCompatibleAdapter) == true;
        var overrideProfiles = overrideCards is null ? null : effective!.Profiles.Where(profile => profile.Kind == AdapterKind.L3 &&
                sessions?.Values.Any(session => session.Target.ProfileId == profile.Id) != true &&
                overrideCards.Any(card => card.AdapterId == profile.AdapterId || canChooseAlternate && card.Kind == profile.Kind.ToString()))
            .Select(profile => new ManagedOverrideProfile(profile.Id, profile.Name, profile.Kind.ToString(), profile.AdapterId,
                canChooseAlternate, desired.OverridePolicy?.AllowedActions.Contains(OverrideAction.ChangeNetworkSettings) == true,
                desired.OverridePolicy?.AllowedActions.Contains(OverrideAction.ChangeTrafficMode) == true
                    ? profile.AllowedTrafficModes.Select(mode => mode.ToString()).ToArray() : null))
            .ToArray();
        var trafficProfiles = NativeLifecycleEnabled && effective?.Revision == desired.Revision &&
            desired.Permissions.UseVpn && desired.Permissions.SelectTrafficMode
            ? effective!.Profiles.Where(profile => profile.AllowedTrafficModes.Length > 1).Select(profile =>
                new ManagedTrafficProfile(profile.Id, profile.Name, desired.Revision,
                    (state.UserTrafficModes?.GetValueOrDefault(profile.Id, profile.DefaultTrafficMode) ?? profile.DefaultTrafficMode).ToString(),
                    profile.AllowedTrafficModes.Select(mode => mode.ToString()).ToArray())).ToArray()
            : null;
        return new("available", observed.ObservedAt, cards, observed.ErrorCode, canSuspend, observed.OverrideUntil,
            assignments is null ? null : effective!.Revision, assignments, assignmentCards,
            overrideProfiles is null ? null : effective!.Revision, overrideProfiles, overrideCards, trafficProfiles, pendingRetirement);
    }

    private static bool ChannelError(Exception error) => error is IOException or InvalidDataException or UnauthorizedAccessException or
        WebSocketException or HttpRequestException or CryptographicException or System.Security.Authentication.AuthenticationException or TimeoutException or JsonException or ArgumentException or
        FormatException or System.Security.SecurityException or InvalidOperationException or System.Management.ManagementException or
        System.Net.NetworkInformation.NetworkInformationException or System.ComponentModel.Win32Exception;

    private static Settings Load()
    {
        CheckDirectory(DirectoryPath);
        CheckFile(SettingsPath);
        using var input = new FileStream(SettingsPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 8192)
            throw new InvalidDataException("Configuration du canal machine invalide.");
        var settings = JsonSerializer.Deserialize<Settings>(input, Json)
            ?? throw new InvalidDataException("Configuration du canal machine absente.");
        if (settings.Schema != "kermaria-managed-adapters-v1" ||
            !L3ActiveProfiles.ValidId(settings.Scope.OrganizationId) || !L3ActiveProfiles.ValidId(settings.Scope.MachineId) ||
            settings.Scope.EnrollmentId == Guid.Empty ||
            settings.LabEthernetBindings is { Length: > 0 } && settings.LabGuestSmbiosUuid is null)
            throw new InvalidDataException("Périmètre de gestion machine invalide.");
        _ = Hash(settings.ServerCertificateSha256);
        _ = Hash(settings.ClientCertificateSha256);
        return settings;
    }

    private static byte[] Hash(string value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit)
            ? Convert.FromHexString(value) : throw new InvalidDataException("Empreinte SHA-256 machine invalide.");

    private static void CheckDirectory(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Stockage machine local fixe requis.");
        var directory = new DirectoryInfo(path);
        PilotProfilesLab.CheckDirectory(directory);
        for (var parent = directory; parent is not null; parent = parent.Parent)
            L3ServiceLab.RequireDacl(parent.GetAccessControl());
    }

    private static void CheckFile(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Fichier de gestion machine absent ou redirigé.");
        var acl = file.GetAccessControl();
        L3ServiceLab.RequireDacl(acl);
        PilotProfilesLab.CheckAcl(acl);
    }

    private sealed class UnavailableExecutor : IManagedOperationExecutor
    {
        public Task<OperationResult> ExecuteAsync(JournaledOperation entry, CancellationToken stop) =>
            Task.FromResult(entry.Result with { Status = OperationStatus.Failed,
                ReportedAt = DateTimeOffset.UtcNow, ErrorCode = "native_provider_unavailable" });

        public Task<OperationResult?> RecoverAsync(JournaledOperation entry, CancellationToken stop) =>
            Task.FromResult<OperationResult?>(null);
    }
}
