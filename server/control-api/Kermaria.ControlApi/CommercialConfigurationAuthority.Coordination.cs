using Kermaria.Configuration;
using Kermaria.TcpIngress;
using System.Security.AccessControl;
using System.Text.Json;

internal sealed partial class CommercialConfigurationAuthority
{
    private readonly HaPeerEvidenceMonitor? heartbeat;
    private readonly HaSupervisionMonitor? supervision;
    private readonly TimeProvider coordinationTime = TimeProvider.System;
    private readonly Dictionary<HaExclusiveRole, ResumeRetry> resumeRetries = new();
    private CoordinationFingerprint? lastRecordedDecision;
    private long? lastAuditFailure;
    private CoordinationAttempt? lastAutomaticResume;
    private PendingOutcome? pendingOutcome;
    private bool reconciledAudit;
    private FileStream? coordinationAuditLock;
    private string coordinationAudit = "waiting";

    private sealed record CoordinationRole(HaRoleState? State, bool? LocalPermit, HaRoleCoordinationDecision Decision);
    private sealed record CoordinationFingerprint(string PeerStatus, CoordinationRole Configuration, CoordinationRole IngressVip);
    private sealed record CoordinationAttempt(Guid OperationId, HaExclusiveRole Role, DateTimeOffset At, string Outcome, ulong Epoch);
    private sealed record PendingOutcome(CoordinationAttempt Attempt, object Decision);
    private sealed record ResumeRetry(long Timestamp, int Failures);
    private static readonly TimeSpan MinimumRetry = TimeSpan.FromSeconds(5);

    private async Task<object> ReadCoordinationAsync(CancellationToken stop)
    {
        if (settings.Coordination is not { } profile || heartbeat is null)
            return new { scope = "authority-coordination", enabled = false, profile = "STRICT" };
        var evidence = heartbeat.Read();
        var listenerRunning = Volatile.Read(ref peer) is not null;
        var configuration = await ObserveCoordinationRoleAsync(profile, evidence, HaExclusiveRole.Configuration, listenerRunning, stop);
        var vip = await ObserveCoordinationRoleAsync(profile, evidence, HaExclusiveRole.IngressVip, listenerRunning, stop);
        return new
        {
            scope = "authority-coordination", enabled = true, profile = profile.Profile, profile.PreferredNode,
            settings.Topology.ClusterId, settings.Topology.Generation, settings.Topology.LocalNode, settings.Topology.PeerNode,
            profile.AutoResumeLocalAuthorities, profile.AcceptAvailabilityTradeoff,
            localProofListenerRunning = listenerRunning, peer = evidence, configuration, ingressVip = vip,
            supervision = supervision?.Read(evidence),
            auditStatus = Volatile.Read(ref coordinationAudit),
            lastAutomaticResume = Volatile.Read(ref lastAutomaticResume)
        };
    }

    private async Task ProbeSupervisionAfterListeningAsync(Task listening, CommercialHaZabbixObservation settings, CancellationToken stop)
    {
        await listening.WaitAsync(stop);
        using var client = new CommercialHaZabbixClient(settings);
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(settings.PollIntervalMs));
        do
        {
            try { supervision!.Record(await client.ReadProblemAsync(root, stop)); }
            catch (Exception error) when (!stop.IsCancellationRequested &&
                (IsRefusal(error) || error is HttpRequestException or TimeoutException or FormatException or KeyNotFoundException))
            { supervision!.Record(null); }
        } while (await timer.WaitForNextTickAsync(stop));
    }

    private async Task ProbePeerAfterListeningAsync(Task listening, RemoteRoleEvidenceClient client, CancellationToken stop)
    {
        var profile = settings.Coordination!;
        await listening.WaitAsync(stop);
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(profile.HeartbeatIntervalMs));
        do
        {
            bool response = await HaPeerHeartbeat.ProbeAsync(settings.Topology, client,
                TimeSpan.FromMilliseconds(profile.HeartbeatTimeoutMs), stop);
            heartbeat!.Record(response);
        } while (await timer.WaitForNextTickAsync(stop));
    }

    private async Task CoordinateAfterListeningAsync(Task listening, RemoteRoleEvidenceClient client, CancellationToken stop)
    {
        var profile = settings.Coordination!;
        await listening.WaitAsync(stop);
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(profile.HeartbeatIntervalMs));
        try
        {
            do
            {
                if (await transition.WaitAsync(0, stop))
                {
                    try
                    {
                        if (Volatile.Read(ref peer) != client) return;
                        var evidence = heartbeat!.Read();
                        var configuration = await ObserveCoordinationRoleAsync(profile, evidence, HaExclusiveRole.Configuration, true, stop);
                        var vip = await ObserveCoordinationRoleAsync(profile, evidence, HaExclusiveRole.IngressVip, true, stop);
                        if (RecordCoordinationDecision(profile, evidence, configuration, vip))
                        {
                            await TryAutomaticResumeAsync(client, profile, HaExclusiveRole.Configuration, configuration, stop);
                            await TryAutomaticResumeAsync(client, profile, HaExclusiveRole.IngressVip, vip, stop);
                        }
                    }
                    finally { transition.Release(); }
                }
            } while (await timer.WaitForNextTickAsync(stop));
        }
        finally { coordinationAuditLock?.Dispose(); }
    }

    private async Task<CoordinationRole> ObserveCoordinationRoleAsync(HaCoordinationSettings profile,
        HaPeerEvidence evidence, HaExclusiveRole role, bool listenerRunning, CancellationToken stop)
    {
        if (role == HaExclusiveRole.IngressVip && ingressVip is null)
            return new(null, null, new("wait", "role-not-configured"));
        try
        {
            HaRoleState? state;
            bool permit;
            if (role == HaExclusiveRole.Configuration)
            {
                state = ReadOrMissing();
                permit = state is { Phase: HaLocalRolePhase.Held } && Lease?.State == state;
            }
            else
                (state, permit) = await ingressVip!.ObservePermitAsync(stop);
            var decision = listenerRunning
                ? HaCoordinationPolicy.Evaluate(profile, settings.Topology.LocalNode, state, permit, evidence)
                : new("wait", "local-proof-listener-unavailable");
            return new(state, permit, decision);
        }
        catch (Exception failure) when (IsRefusal(failure) && !stop.IsCancellationRequested)
        {
            return new(null, null, new("wait", "local-role-unverifiable"));
        }
    }

    private bool RecordCoordinationDecision(HaCoordinationSettings profile, HaPeerEvidence evidence,
        CoordinationRole configuration, CoordinationRole vip)
    {
        var current = new CoordinationFingerprint(evidence.Status, configuration, vip);
        if (current == lastRecordedDecision && lastAuditFailure is null && pendingOutcome is null && reconciledAudit) return true;
        if (lastAuditFailure is long failure && coordinationTime.GetElapsedTime(failure) < MinimumRetry) return false;
        try
        {
            if (!reconciledAudit)
            {
                coordinationAuditLock ??= LockAuthorityAudit("configuration-ha-coordination.lock");
                ReconcileInterruptedAudits();
                reconciledAudit = true;
            }
            FlushPendingOutcome();
            if (current != lastRecordedDecision)
            {
                AuditCoordination(Guid.NewGuid(), "observed", new
                {
                    profile = profile.Profile, evidence, configuration, ingressVip = vip,
                    supervision = supervision?.Read(evidence),
                    previous = lastRecordedDecision, outcome = "observed"
                });
                lastRecordedDecision = current;
            }
            lastAuditFailure = null;
            Volatile.Write(ref coordinationAudit, "recorded");
            return true;
        }
        catch (Exception error) when (IsRefusal(error))
        {
            lastAuditFailure = coordinationTime.GetTimestamp();
            Volatile.Write(ref coordinationAudit, "unavailable");
            return false;
        }
    }

    private async Task TryAutomaticResumeAsync(RemoteRoleEvidenceClient client, HaCoordinationSettings profile,
        HaExclusiveRole role, CoordinationRole observation, CancellationToken stop)
    {
        if (observation.State is not { Phase: HaLocalRolePhase.Held } expected ||
            observation.Decision.Action != "try-reauthorize-local" || Volatile.Read(ref peer) != client ||
            pendingOutcome is not null || lastAuditFailure is not null) return;
        resumeRetries.TryGetValue(role, out var retry);
        if (retry is not null && coordinationTime.GetElapsedTime(retry.Timestamp) < ResumeDelay(retry.Failures)) return;
        var evidence = heartbeat!.Read();
        var decision = HaCoordinationPolicy.Evaluate(profile, settings.Topology.LocalNode, expected, false, evidence);
        if (decision.Action != "try-reauthorize-local") return;

        var id = Guid.NewGuid();
        try
        {
            AuditCoordination(id, "prepared", new
            {
                profile = profile.Profile, role, evidence, supervision = supervision?.Read(evidence), before = expected, decision
            });
        }
        catch (Exception error) when (IsRefusal(error))
        {
            lastAuditFailure = coordinationTime.GetTimestamp();
            Volatile.Write(ref coordinationAudit, "unavailable");
            Volatile.Write(ref lastAutomaticResume, new(id, role, coordinationTime.GetUtcNow(), "audit-unavailable", expected.Epoch));
            return;
        }

        HaRoleState? after = null;
        string outcome;
        try
        {
            if (Volatile.Read(ref peer) != client ||
                HaCoordinationPolicy.Evaluate(profile, settings.Topology.LocalNode, expected, false, heartbeat.Read()).Action != "try-reauthorize-local")
                outcome = "deferred-stale-observation";
            else
            {
                after = role == HaExclusiveRole.Configuration
                    ? await AcquireAsync(client, stop, expected)
                    : await AcquireVipAsync(client, stop, expected);
                outcome = "reauthorized";
            }
        }
        catch (Exception error) when (IsRefusal(error))
        {
            outcome = stop.IsCancellationRequested ? "cancelled" : "refused";
        }
        if (after is null)
            resumeRetries[role] = new(coordinationTime.GetTimestamp(), Math.Min((retry?.Failures ?? 0) + 1, 9));
        else resumeRetries.Remove(role);
        var attempt = new CoordinationAttempt(id, role, coordinationTime.GetUtcNow(), outcome, expected.Epoch);
        pendingOutcome = new(attempt, new { profile = profile.Profile, role, evidence, before = expected, after, decision, outcome });
        try { FlushPendingOutcome(); }
        catch (Exception error) when (IsRefusal(error))
        {
            lastAuditFailure = coordinationTime.GetTimestamp();
            Volatile.Write(ref coordinationAudit, "unavailable");
            Volatile.Write(ref lastAutomaticResume, attempt with { Outcome = outcome + "-audit-unavailable" });
        }
        stop.ThrowIfCancellationRequested();
    }

    internal static TimeSpan ResumeDelay(int failures) => TimeSpan.FromSeconds(
        Math.Min(900, 5 * (1 << (Math.Clamp(failures, 1, 9) - 1))));

    private FileStream LockAuthorityAudit(string name)
    {
        if (!OperatingSystem.IsWindows()) throw new InvalidOperationException("Machine audit requires Windows.");
        StorageSecurity.Verify(root, false);
        string path = Path.Combine(root, name);
        StorageSecurity.VerifyFileIfPresent(path, confidential: true);
        var stream = new FileInfo(path).Create(FileMode.OpenOrCreate, FileSystemRights.FullControl,
            FileShare.None, 4096, FileOptions.None, StorageSecurity.CreateMachineCredentialSecurity());
        try
        {
            StorageSecurity.Verify(path, confidential: true);
            if (stream.Length != 0) throw new InvalidDataException("Invalid HA coordination audit lock.");
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    private void FlushPendingOutcome()
    {
        if (pendingOutcome is not { } pending) return;
        AuditCoordination(pending.Attempt.OperationId, "outcome", pending.Decision);
        pendingOutcome = null;
        Volatile.Write(ref lastAutomaticResume, pending.Attempt);
        Volatile.Write(ref coordinationAudit, "recorded");
    }

    private void ReconcileInterruptedAudits()
    {
        const string prefix = "configuration-ha-coordination-";
        const string suffix = "-prepared.json";
        foreach (string path in Directory.EnumerateFiles(root, prefix + "*" + suffix))
        {
            string name = Path.GetFileName(path);
            if (!name.StartsWith(prefix, StringComparison.Ordinal) || !name.EndsWith(suffix, StringComparison.Ordinal) ||
                !Guid.TryParseExact(name.AsSpan(prefix.Length, name.Length - prefix.Length - suffix.Length), "N", out Guid id) || id == Guid.Empty)
                throw new InvalidDataException("Invalid HA audit filename.");
            string outcomePath = Path.Combine(root, $"{prefix}{id:N}-outcome.json");
            bool invalidOutcome = false;
            if (File.Exists(outcomePath))
            {
                StorageSecurity.Verify(outcomePath, confidential: true);
                try
                {
                    var completed = ReadAuditDecision(outcomePath, id, "outcome");
                    if (completed.TryGetProperty("outcome", out var result) &&
                        result.ValueKind == JsonValueKind.String && result.GetString() is
                            "reauthorized" or "refused" or "cancelled" or "deferred-stale-observation" or "interrupted-unknown")
                        continue;
                }
                catch (Exception error) when (error is JsonException or InvalidDataException) { }
                invalidOutcome = true;
            }
            StorageSecurity.Verify(path, confidential: true);
            var prepared = ReadAuditDecision(path, id, "prepared");
            if (invalidOutcome)
                File.Move(outcomePath, Path.Combine(root, $"{prefix}{id:N}-invalid-{Guid.NewGuid():N}.json"));
            AuditCoordination(id, "outcome", new { outcome = "interrupted-unknown", prepared, invalidOutcome });
        }
    }

    private static JsonElement ReadAuditDecision(string path, Guid id, string expectedPhase)
    {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is < 2 or > 16384) throw new InvalidDataException("Invalid HA audit size.");
        using var json = JsonDocument.Parse(input);
        var document = json.RootElement;
        if (document.ValueKind != JsonValueKind.Object ||
            !document.TryGetProperty("operationId", out var operation) || operation.ValueKind != JsonValueKind.String ||
            !operation.TryGetGuid(out Guid actual) || actual != id ||
            !document.TryGetProperty("phase", out var phase) || phase.ValueKind != JsonValueKind.String ||
            phase.GetString() != expectedPhase ||
            !document.TryGetProperty("decision", out var decision) || decision.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Invalid HA audit identity or phase.");
        return decision.Clone();
    }

    private void AuditCoordination(Guid id, string phase, object decision) =>
        EngineProvisionApi.AuditHaCoordination(root, id, phase, new
        {
            operationId = id, phase, at = coordinationTime.GetUtcNow(), actor = "ha-coordinator",
            settings.Topology.ClusterId, settings.Topology.Generation, settings.Topology.LocalNode, settings.Topology.PeerNode, decision
        });
}
