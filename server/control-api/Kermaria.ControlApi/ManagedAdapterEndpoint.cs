using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ManagedAdapters;

internal sealed record ManagedDeviceSummary(string ClientId, Guid EnrollmentId, string State, DateTimeOffset ExpiresAt, bool Online);
internal sealed record ManagedAdapterBinding(Enrollment Enrollment, string CertificateSha256, DateTimeOffset ExpiresAt);

internal sealed class ManagedAdapterEndpoint
{
    private readonly string root;
    private readonly Action<string> checkDirectory;
    private readonly Action<string> checkFile;
    internal ManagedAdapterEndpoint(string root) : this(root, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile) { }
    // Test seam; production uses the protected Windows storage constructor above.
    internal ManagedAdapterEndpoint(string root, Action<string> checkDirectory, Action<string> checkFile)
    {
        this.root = root;
        this.checkDirectory = checkDirectory;
        this.checkFile = checkFile;
        overrides = new(root);
    }
    internal ManagedAdapterBinding ExportBinding(string organization, string client, DateTimeOffset now)
    {
        lock (journalGate)
        {
            var binding = ReadBinding(MachineDirectory(organization, client), organization, client);
            if (binding.Enrollment.Status != EnrollmentStatus.Enrolled || binding.ExpiresAt <= now)
                throw new UnauthorizedAccessException("Enrôlement approuvé actif requis.");
            if (ReadJournal(MachineDirectory(organization, client), binding.Enrollment.Scope, journal => journal.Read()).Desired is null)
                throw new InvalidDataException("Publier une configuration du poste avant d’exporter son rattachement.");
            return binding;
        }
    }
    private const int MaxChannels = 64;
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false) }
    };
    private readonly ConcurrentDictionary<string, byte> online = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim slots = new(MaxChannels, MaxChannels);
    private readonly object journalGate = new();
    private readonly ManagedOverrideAuthority overrides;

    internal async Task HandleAsync(HttpContext context, string organization, string client, string certificateSha256,
        Func<CancellationToken, Task<bool>> reauthorize, LabState audit, string correlation, TimeProvider clock)
    {
        var actor = new Principal("managed-device", "machine", organization);
        if (!context.WebSockets.IsWebSocketRequest ||
            !context.WebSockets.WebSocketRequestedProtocols.SequenceEqual([ManagementChannel.Subprotocol]))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        var directory = MachineDirectory(organization, client);
        var stop = context.RequestAborted;
        if (!await slots.WaitAsync(0, stop))
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }
        bool reserved = false;
        try
        {
            var binding = ReadBinding(directory, organization, client);
            if (!Allows(binding, certificateSha256, clock.GetUtcNow()))
            {
                context.Response.StatusCode = audit.Audit(actor, "machine.managed.channel", client, "denied", correlation)
                    ? StatusCodes.Status403Forbidden : StatusCodes.Status503ServiceUnavailable;
                return;
            }
            if (!online.TryAdd(directory, 0))
            {
                context.Response.StatusCode = StatusCodes.Status409Conflict;
                return;
            }

            reserved = true;
            _ = ReadJournal(directory, binding.Enrollment.Scope, journal => journal.Read());
            if (!audit.Audit(actor, "machine.managed.channel", client, "opened", correlation))
            {
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                return;
            }

            using var socket = await context.WebSockets.AcceptWebSocketAsync(ManagementChannel.Subprotocol);
            var peer = new ManagedChannelPeer(socket, binding.Enrollment.Scope);
            await DispatchAsync(peer, directory, binding, certificateSha256, reauthorize, audit, actor, correlation, clock, stop);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            CryptographicException or JsonException or WebSocketException or HttpRequestException or InvalidOperationException or OperationCanceledException or
            System.Security.SecurityException or ArgumentException)
        {
            audit.Audit(actor, "machine.managed.channel", client, "closed_or_unavailable", correlation);
            if (!context.Response.HasStarted)
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        }
        finally
        {
            if (reserved)
                online.TryRemove(directory, out _);
            slots.Release();
        }
    }

    private async Task DispatchAsync(ManagedChannelPeer peer, string directory, ManagedAdapterBinding initial, string pin,
        Func<CancellationToken, Task<bool>> reauthorize, LabState audit, Principal actor, string correlation,
        TimeProvider clock, CancellationToken stop)
    {
        var scope = initial.Enrollment.Scope;
        long sentRevision = 0;
        var nextPing = DateTimeOffset.MinValue;
        var nextObservation = DateTimeOffset.MinValue;
        var nextAuthorization = DateTimeOffset.MinValue;
        var nextOperationAttempt = DateTimeOffset.MinValue;
        var nextVerifierCheck = DateTimeOffset.MinValue;
        (long Configuration, long Password, long? Recovery)? synchronized = null;
        while (!stop.IsCancellationRequested)
        {
            using var exchange = CancellationTokenSource.CreateLinkedTokenSource(stop);
            exchange.CancelAfter(TimeSpan.FromSeconds(20));
            var token = exchange.Token;
            var current = ReadBinding(directory, scope.OrganizationId, scope.MachineId);
            var now = clock.GetUtcNow();
            if (current.Enrollment != initial.Enrollment || !Allows(current, pin, now))
                throw new UnauthorizedAccessException("Enrôlement révoqué ou remplacé.");

            var state = ReadJournal(directory, scope, journal => journal.Read());
            var desired = state.Desired;
            var pending = state.Operations.SingleOrDefault(entry => entry.Result.Status == OperationStatus.Pending);
            bool sendConfiguration = desired is not null && desired.Revision != sentRevision;
            bool sendOperation = pending is not null && now >= nextOperationAttempt;
            if (sendConfiguration || sendOperation || now >= nextAuthorization)
            {
                if (!await reauthorize(token))
                    throw new UnauthorizedAccessException("Identité machine révoquée.");
                nextAuthorization = now.AddSeconds(15);
            }

            if (sendConfiguration)
            {
                await peer.SendConfigurationAsync(desired!, token);
                sentRevision = desired!.Revision;
            }
            if (desired?.OverridePolicy is not null && (sendConfiguration || now >= nextVerifierCheck))
            {
                var material = overrides.ReadMaterial(directory, desired);
                if (material is not null)
                {
                    var identity = (material.ConfigurationRevision, material.Password.Revision, material.Recovery?.Revision);
                    if (synchronized != identity)
                    {
                        if (!await reauthorize(token))
                            throw new UnauthorizedAccessException("Identité machine révoquée.");
                        var receipt = await peer.SendOverrideMaterialAsync(material, desired, token);
                        if (!audit.Audit(actor, "machine.managed.override-sync", scope.MachineId,
                            $"password_{receipt.PasswordRevision}_recovery_{receipt.RecoveryRevision?.ToString() ?? "none"}_received", correlation))
                            throw new IOException("Audit de réception indisponible.");
                        synchronized = identity;
                    }
                }
                nextVerifierCheck = clock.GetUtcNow().AddSeconds(15);
            }
            if (sendOperation)
            {
                if (!audit.Audit(actor, "machine.managed.operation", pending!.Operation.Id.ToString("D"), "dispatch", correlation))
                    throw new IOException("Audit du canal indisponible.");
                var reply = await peer.SendOperationAsync(pending.Operation, token);
                if (!await reauthorize(token))
                    throw new UnauthorizedAccessException("Identité machine révoquée.");
                if (reply.Status is OperationStatus.Applied or OperationStatus.Failed)
                {
                    if (!audit.Audit(actor, "machine.managed.operation", reply.OperationId.ToString("D"), reply.Status.ToString(), correlation))
                        throw new IOException("Audit du résultat indisponible.");
                    ReadJournal(directory, scope, journal => journal.Complete(reply));
                }
                nextOperationAttempt = clock.GetUtcNow().AddSeconds(10);
            }

            if (desired is not null && (sendConfiguration || sendOperation || now >= nextObservation))
            {
                var observation = await peer.ReadObservationAsync(token);
                ReadJournal(directory, scope, journal => journal.RecordObservation(observation, clock.GetUtcNow()));
                nextObservation = clock.GetUtcNow().AddSeconds(30);
            }

            if (now >= nextPing)
            {
                await peer.PingAsync(token);
                nextPing = clock.GetUtcNow().AddSeconds(15);
            }
            await Task.Delay(TimeSpan.FromSeconds(3), clock, stop);
        }
    }

    internal bool StoreOverridePassword(string organization, long revision, string password) =>
        overrides.StorePassword(organization, revision, password);

    internal string IssueOverrideRecovery(string organization, string client, long revision, DateTimeOffset now) =>
        WithEnrollment(organization, client, now, (_, _) => overrides.IssueRecovery(MachineDirectory(organization, client), revision));

    internal ManagedDeviceSummary[] List(string organization, DateTimeOffset now)
    {
        checkDirectory(root);
        var devices = new List<ManagedDeviceSummary>();
        int checkedDirectories = 0;
        foreach (var directory in Directory.EnumerateDirectories(root))
        {
            if (!EngineStatusClient.ValidThumbprint(Path.GetFileName(directory)))
                continue;
            if (++checkedDirectories > 4096)
                throw new InvalidDataException("Inventaire des postes trop volumineux.");
            checkDirectory(directory);
            if (!File.Exists(Path.Combine(directory, "enrollment.json")))
                continue;
            var binding = ReadBinding(directory);
            var scope = binding.Enrollment.Scope;
            if (!string.Equals(Path.GetFullPath(directory), Path.GetFullPath(MachineDirectory(scope.OrganizationId, scope.MachineId)), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Emplacement d’enrôlement incohérent.");
            if (scope.OrganizationId != organization)
                continue;
            var status = binding.Enrollment.Status == EnrollmentStatus.Revoked ? "revoked" :
                binding.ExpiresAt <= now ? "expired" : binding.Enrollment.Status == EnrollmentStatus.Enrolled ? "enrolled" : "pending";
            devices.Add(new(scope.MachineId, scope.EnrollmentId, status, binding.ExpiresAt,
                status == "enrolled" && online.ContainsKey(directory)));
        }
        return [.. devices.OrderBy(device => device.ClientId, StringComparer.Ordinal)];
    }

    internal bool IsOnline(string organization, string client) => online.ContainsKey(MachineDirectory(organization, client));

    internal T WithEnrollment<T>(string organization, string client, DateTimeOffset now,
        Func<ManagedMachineJournal, MachineScope, T> action)
    {
        var directory = MachineDirectory(organization, client);
        var binding = ReadBinding(directory, organization, client);
        if (binding.Enrollment.Status != EnrollmentStatus.Enrolled || binding.ExpiresAt <= now)
            throw new UnauthorizedAccessException("Enrôlement administré indisponible.");
        var scope = binding.Enrollment.Scope;
        return ReadJournal(directory, scope, journal => action(journal, scope));
    }

    internal ManagedAdapterBinding Enroll(string organization, string client, Guid enrollmentId, string pin,
        DateTimeOffset expiresAt, DateTimeOffset now)
    {
        if (!EngineStatusClient.ValidThumbprint(pin) || expiresAt <= now)
            throw new InvalidDataException("Certificat ou expiration d’enrôlement invalide.");
        var scope = new MachineScope(organization, client, enrollmentId);
        var candidate = new ManagedAdapterBinding(new(ManagedValidation.Version, scope, 1, EnrollmentStatus.Enrolled),
            pin, expiresAt);
        ManagedValidation.Validate(candidate.Enrollment, scope);
        var directory = MachineDirectory(organization, client);

        lock (journalGate)
        {
            checkDirectory(root);
            Directory.CreateDirectory(directory);
            checkDirectory(directory);
            var file = Path.Combine(directory, "enrollment.json");
            if (File.Exists(file))
            {
                var existing = ReadBinding(directory, organization, client);
                if (existing != candidate)
                    throw new InvalidDataException("Un autre enrôlement existe déjà pour ce poste.");
                _ = ReadJournal(directory, scope, journal => journal.Read());
                return existing;
            }

            using var journal = new ManagedMachineJournal(directory, scope, checkDirectory,
                checkFile, initialize: true);
            WriteBinding(directory, file, candidate, overwrite: false);
            return candidate;
        }
    }

    internal Enrollment Revoke(string organization, string client, Guid enrollmentId)
    {
        var directory = MachineDirectory(organization, client);
        lock (journalGate)
        {
            var existing = ReadBinding(directory, organization, client);
            if (existing.Enrollment.Scope.EnrollmentId != enrollmentId)
                throw new InvalidDataException("Identifiant d’enrôlement périmé.");
            if (existing.Enrollment.Status == EnrollmentStatus.Revoked)
                return existing.Enrollment;

            var revoked = existing.Enrollment with { Status = EnrollmentStatus.Revoked };
            WriteBinding(directory, Path.Combine(directory, "enrollment.json"),
                existing with { Enrollment = revoked }, overwrite: true);
            return revoked;
        }
    }

    // The caller holds the approved identity authority lock while committing this CAS.
    internal ManagedAdapterBinding RotateCertificate(string organization, string client, Guid enrollmentId,
        string expectedPin, string newPin, DateTimeOffset expiresAt, DateTimeOffset now)
    {
        if (enrollmentId == Guid.Empty || !EngineStatusClient.ValidThumbprint(expectedPin) ||
            !EngineStatusClient.ValidThumbprint(newPin) || expectedPin == newPin || expiresAt <= now)
            throw new InvalidDataException("Paramètres de rotation invalides.");
        var directory = MachineDirectory(organization, client);
        lock (journalGate)
        {
            var existing = ReadBinding(directory, organization, client);
            if (existing.Enrollment.Status != EnrollmentStatus.Enrolled || existing.Enrollment.Scope.EnrollmentId != enrollmentId ||
                existing.CertificateSha256 != expectedPin || existing.Enrollment.Generation == long.MaxValue)
                throw new InvalidDataException("Enrôlement ou empreinte attendue périmés.");
            _ = ReadJournal(directory, existing.Enrollment.Scope, journal => journal.Read());
            var updated = existing with { Enrollment = existing.Enrollment with { Generation = existing.Enrollment.Generation + 1 },
                CertificateSha256 = newPin, ExpiresAt = expiresAt };
            WriteBinding(directory, Path.Combine(directory, "enrollment.json"), updated, overwrite: true);
            return updated;
        }
    }

    private void WriteBinding(string directory, string file, ManagedAdapterBinding binding, bool overwrite)
    {
        var temporary = Path.Combine(directory, ".enrollment-" + Guid.NewGuid().ToString("N"));
        try
        {
            checkDirectory(directory);
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 4096, FileOptions.WriteThrough))
            {
                JsonSerializer.Serialize(stream, binding, Json);
                stream.Flush(flushToDisk: true);
            }
            checkFile(temporary);
            if (overwrite)
                checkFile(file);
            File.Move(temporary, file, overwrite);
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
    }

    private string MachineDirectory(string organization, string client)
    {
        if (!LabSettings.ValidId(organization) || !LabSettings.ValidId(client))
            throw new InvalidDataException("Périmètre d’enrôlement invalide.");
        var directory = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(organization + "\n" + client)));
        return Path.Combine(root, directory);
    }

    private ManagedAdapterBinding ReadBinding(string directory, string organization, string client)
    {
        var binding = ReadBinding(directory);
        if (binding.Enrollment.Scope.OrganizationId != organization || binding.Enrollment.Scope.MachineId != client)
            throw new InvalidDataException("Enrôlement d’un autre poste.");
        return binding;
    }

    private ManagedAdapterBinding ReadBinding(string directory)
    {
        checkDirectory(directory);
        var file = Path.Combine(directory, "enrollment.json");
        checkFile(file);
        using var input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (input.Length is <= 0 or > 4096)
            throw new InvalidDataException("Taille d’enrôlement administré invalide.");
        var binding = JsonSerializer.Deserialize<ManagedAdapterBinding>(input, Json)
            ?? throw new InvalidDataException("Enrôlement administré absent.");
        var scope = binding.Enrollment.Scope;
        ManagedValidation.Validate(binding.Enrollment, scope);
        if (!LabSettings.ValidId(scope.OrganizationId) || !LabSettings.ValidId(scope.MachineId) ||
            !EngineStatusClient.ValidThumbprint(binding.CertificateSha256) || binding.ExpiresAt == default)
            throw new InvalidDataException("Enrôlement administré incohérent.");
        return binding;
    }

    private static bool Allows(ManagedAdapterBinding binding, string certificateSha256, DateTimeOffset now) =>
        binding.Enrollment.Status == EnrollmentStatus.Enrolled && binding.ExpiresAt > now &&
        string.Equals(binding.CertificateSha256, certificateSha256, StringComparison.Ordinal);

    private T ReadJournal<T>(string directory, MachineScope scope, Func<ManagedMachineJournal, T> action)
    {
        lock (journalGate)
        {
            using var journal = new ManagedMachineJournal(directory, scope, checkDirectory, checkFile);
            return action(journal);
        }
    }
}
