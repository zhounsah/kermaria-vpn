using System.Text.Json;
using Kermaria.Client;

namespace Kermaria.Agent;

internal sealed record PilotRequest(int version, string challenge, Guid requestId, string operation, string? profileId, Guid? commandId, Guid? sessionId);
internal sealed record PilotPublicProfile(string id, string displayName, string organization, string hub, uint port, string serverName, string mac, string readiness);
internal sealed record PilotResponse(int version, Guid requestId, string result, string state, DateTimeOffset observedAtUtc,
    PilotPublicProfile[]? profiles = null, Guid? sessionId = null, string? errorCode = null, DateTimeOffset? errorAtUtc = null, string? profileId = null,
    [property:System.Text.Json.Serialization.JsonIgnore(Condition=System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)] string? transport = null);

// All state, commands, replay records and session transitions share one lock.
internal sealed class PilotControllerLab
{
    private readonly object gate = new();
    private IReadOnlyList<PilotProfile> profiles;
    private readonly Action<string> audit;
    private readonly Func<LabServiceSettings, Action<string>, CancellationToken, Task> run;
    private readonly Func<PilotProfile, string> readiness;
    private readonly NetworkChangeManager? network;
    private readonly Func<PilotProfile, Guid, NetworkChangeSet?>? networkPolicy;
    private readonly Func<PilotProfile, Guid, AcceptedSessionLab, NetworkChangeSet?>? effectiveNetworkPolicy;
    private readonly bool requireAcceptedProof;
    private readonly Dictionary<(string, Guid), (string fingerprint, string result, string? error)> commands = new();
    private string state = "Disconnected";
    private string? errorCode;
    private string? actualTransport;
    private DateTimeOffset? errorAt;
    private PilotProfile? current;
    private Guid? sessionId;
    private CancellationTokenSource? cancellation;
    private Task? sessionTask;
    private bool finalAck, cleanNoLease, unconfirmed, stopping;

    internal PilotControllerLab(IReadOnlyList<PilotProfile> profiles, Action<string> audit,
        Func<LabServiceSettings, Action<string>, CancellationToken, Task>? run = null, Func<PilotProfile, string>? readiness = null,
        NetworkChangeManager? network = null, Func<PilotProfile, Guid, NetworkChangeSet?>? networkPolicy = null,
        Func<PilotProfile, Guid, AcceptedSessionLab, NetworkChangeSet?>? effectiveNetworkPolicy = null,
        bool requireAcceptedProof = true)
    { this.profiles = profiles; this.audit = audit; this.run = run ?? ((settings, report, token) => LabServiceSession.RunOnceAsync(settings, report, token)); this.readiness = readiness ?? PilotProfilesLab.Readiness;
      this.network = network; this.networkPolicy = networkPolicy; this.effectiveNetworkPolicy = effectiveNetworkPolicy;
      this.requireAcceptedProof = requireAcceptedProof; }

    internal string ManagedState { get { lock (gate) return state; } }
    internal bool ManagedCleanupConfirmed
    {
        get { lock (gate) return sessionTask is { IsCompleted: true } && !unconfirmed && (finalAck || cleanNoLease); }
    }

    internal IReadOnlyList<PilotProfile> ProfilesSnapshot() { lock (gate) return profiles; }
    internal bool ReplaceProfiles(IReadOnlyList<PilotProfile> replacement)
    {
        lock (gate)
        {
            if (stopping || state == "Quarantine" || state is "Connecting" or "Connected" or "Disconnecting" || sessionTask is { IsCompleted: false })
                return false;
            profiles = replacement;
            return true;
        }
    }

    private void State(string value, string? error = null)
    {
        state = value; errorCode = error; errorAt = error is null ? null : DateTimeOffset.UtcNow;
        try { audit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY", event_name = "pilot_state", state = value, code = error })); }
        catch { /* Audit failure must not interrupt cleanup. */ }
    }

    private PilotResponse Reply(PilotRequest request, string result, string? code = null, PilotPublicProfile[]? list = null)
        => new(1, request.requestId, result, state, DateTimeOffset.UtcNow, list, sessionId, code ?? errorCode, code is null ? errorAt : DateTimeOffset.UtcNow, current?.Id,
            request.operation == "status" && state == "Connected" ? actualTransport : null);

    private PilotPublicProfile Public(PilotProfile p) => new(p.Id, p.DisplayName, p.Settings.Profile.Organization,
        p.Settings.Profile.Hub, p.Settings.Profile.Port, p.Settings.ServerName, BitConverter.ToString(p.Settings.Profile.Mac.ToArray()), readiness(p));

    internal PilotResponse Handle(string sid, PilotRequest r)
    {
        lock (gate)
        {
            PilotResponse response;
            var visible = profiles.Where(p => p.AuthorizedSids.Contains(sid)).ToArray();
            var selected = visible.FirstOrDefault(p => p.Id == r.profileId);
            if (r.operation == "list")
                response = new(1, r.requestId, "accepted", current is null || current.AuthorizedSids.Contains(sid) ? state : "Disconnected", DateTimeOffset.UtcNow,
                    visible.Select(Public).ToArray(), current?.AuthorizedSids.Contains(sid) == true ? sessionId : null,
                    profileId: current?.AuthorizedSids.Contains(sid) == true ? current.Id : null);
            else if (r.operation == "status")
                response = current is null || current.AuthorizedSids.Contains(sid)
                    ? Reply(r, "accepted") : new(1, r.requestId, "denied", "Disconnected", DateTimeOffset.UtcNow, errorCode: "denied", errorAtUtc: DateTimeOffset.UtcNow);
            else if (r.operation is not ("connect" or "disconnect") || selected is null || r.commandId is null)
                response = ReplyHidden(r, "denied", "denied");
            else if (current is not null && !current.AuthorizedSids.Contains(sid))
                response = ReplyHidden(r, "conflict", "session_active");
            else
            {
                var key = (sid, r.commandId.Value);
                var fingerprint = r.operation + "|" + r.profileId + "|" + r.sessionId;
                if (commands.TryGetValue(key, out var cached))
                    response = cached.fingerprint == fingerprint ? Reply(r, cached.result, cached.error) : ReplyHidden(r, "conflict", "command_reused");
                else if (commands.Count >= 256)
                    response = ReplyHidden(r, "error", "command_cache_full");
                else
                {
                    string result = "accepted"; string? code = null;
                    if (stopping || state == "Quarantine") { result = "denied"; code = "quarantine"; }
                    else if (r.operation == "connect")
                    {
                        if (state is "Connecting" or "Connected" or "Disconnecting" || sessionTask is { IsCompleted: false }) { result = "conflict"; code = "session_active"; }
                        else if (readiness(selected) != "ready") { result = "denied"; code = "profile_not_ready"; }
                        else
                        {
                            current = selected; sessionId = Guid.NewGuid(); finalAck = false; cleanNoLease = false; unconfirmed = false; actualTransport = null;
                            cancellation = new CancellationTokenSource(); State("Connecting");
                            var id = sessionId.Value; var token = cancellation.Token;
                            sessionTask = Task.Run(() => RunSession(selected, id, token));
                        }
                    }
                    else if (current?.Id != selected.Id || sessionId != r.sessionId || state is not ("Connecting" or "Connected"))
                    { result = "conflict"; code = "session_mismatch"; }
                    else { State("Disconnecting"); cancellation!.Cancel(); _ = WatchDrain(sessionId!.Value); }
                    commands.Add(key, (fingerprint, result, code));
                    response = Reply(r, result, code);
                }
            }
            audit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, sid, operation = r.operation, profileId = r.profileId,
                commandId = r.commandId, decision = response.result, code = response.errorCode }));
            return response;
        }
    }
    private PilotResponse ReplyHidden(PilotRequest r, string result, string code) =>
        new(1, r.requestId, result, "Disconnected", DateTimeOffset.UtcNow, errorCode: code, errorAtUtc: DateTimeOffset.UtcNow);

    private async Task RunSession(PilotProfile p, Guid id, CancellationToken token)
    {
        bool failed = false;
        try { await run(p.Settings, message => Observe(id, message), token).ConfigureAwait(false); failed = !token.IsCancellationRequested; }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch { failed = true; }
        bool networkFailed = false;
        try { network?.ReconcileAndRollback(); }
        catch { networkFailed = true; }
        lock (gate)
        {
            if (sessionId != id) return;
            if (networkFailed) State("Quarantine", "network_rollback_unconfirmed");
            else if (unconfirmed || (token.IsCancellationRequested && !finalAck && !cleanNoLease)) State("Quarantine", errorCode ?? "revoke_unconfirmed");
            else if (failed) State("Error", "session_failed");
            else if (finalAck || cleanNoLease) { State("Disconnected"); current = null; sessionId = null; }
            else State("Error", "session_ended");
        }
    }
    private void Observe(Guid id, string message)
    {
        lock (gate)
        {
            if (sessionId != id) return;
            if (message is "transport_admitted=quic_udp" or "transport_admitted=tls_tcp")
            {
                actualTransport = message["transport_admitted=".Length..];
                try { audit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY", event_name = "pilot_transport_admitted", transport = actualTransport })); } catch { }
            }
            // Persist the bounded, internal revoke result before a state change
            // collapses distinct KVX1 failures into revoke_unconfirmed.
            if (message.StartsWith("early_revoke_failure error_kind=", StringComparison.Ordinal) ||
                message.StartsWith("final_revoke_unconfirmed error_kind=", StringComparison.Ordinal) ||
                message.StartsWith("session_quarantined reason=", StringComparison.Ordinal))
            {
                var detail = message.AsSpan();
                if (detail.Length <= 120 && detail.IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ =".AsSpan()) < 0)
                {
                    try { audit(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY",
                        event_name = "pilot_revoke_diagnostic", sessionId = id, detail = message })); }
                    catch { /* Diagnostic logging must not interrupt revocation. */ }
                }
            }
            if (message.StartsWith("readiness stage=acknowledged ", StringComparison.Ordinal) && state == "Connecting")
            {
                if (requireAcceptedProof || current?.L3Required == true) return; // diagnostic text is not an authenticated session identity
                try
                {
                    var changes = current is not null ? networkPolicy?.Invoke(current, id) : null;
                    if (networkPolicy is not null && changes is null) throw new EffectivePolicyUnavailableException();
                    if (changes is not null)
                    {
                        if (network is null || changes.ProfileId != current!.Id || changes.SessionGeneration != id)
                            throw new InvalidDataException("Politique réseau incompatible avec la session");
                        network.ApplyConnected(changes);
                    }
                    State("Connected");
                }
                catch (EffectivePolicyUnavailableException) { unconfirmed = true; State("Quarantine", "effective_policy_unavailable"); cancellation?.Cancel(); }
                catch { unconfirmed = true; State("Quarantine", "network_apply_failed"); cancellation?.Cancel(); }
            }
            else if (message == "final_revoke_acknowledged") finalAck = true;
            else if (message == "session_cleanup_no_lease") cleanNoLease = true;
            else if (message.StartsWith("final_revoke_unconfirmed", StringComparison.Ordinal) || message == "early_revoke_pending_timeout" ||
                message.StartsWith("drain_unconfirmed", StringComparison.Ordinal) || message.StartsWith("session_quarantined", StringComparison.Ordinal) ||
                message == "session_cleanup_unconfirmed_resources_retained") { unconfirmed = true; State("Quarantine", "revoke_unconfirmed"); }
            else if (message.StartsWith("session_path_failed", StringComparison.Ordinal) && state is "Connecting" or "Connected") State("Error", "session_failed");
        }
    }
    internal void ObserveAccepted(LabServiceSettings settings, AcceptedSessionLab accepted)
    {
        PilotProfile profile;
        Guid id;
        lock (gate)
        {
            if (state != "Connecting" || current is null || !ReferenceEquals(current.Settings, settings) ||
                (!current.L3Required && !requireAcceptedProof) || sessionId is null) return;
            profile = current;
            id = sessionId.Value;
        }
        try
        {
            var b = accepted.Binding;
            if (!b.Valid || b.Organization != settings.Profile.Organization || b.Hub != settings.Profile.Hub ||
                b.Instance != Convert.ToHexString(settings.Profile.InstanceId) || b.Generation == 0 ||
                b.Session.Length != 32 || b.Session.Any(c => !char.IsAsciiHexDigit(c)) ||
                b.Session.All(c => c == '0') || accepted.PolicyRevision == 0 ||
                accepted.ExpiresAtUnixSeconds <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                throw new EffectivePolicyUnavailableException();
            // The mTLS request may block: allow disconnect and service stop to
            // cancel the session while it is in flight, then recheck ownership.
            var changes = profile.L3Required
                ? effectiveNetworkPolicy?.Invoke(profile, id, accepted) ?? throw new EffectivePolicyUnavailableException()
                : null;
            lock (gate)
            {
                if (state != "Connecting" || stopping || sessionId != id || !ReferenceEquals(current, profile) || cancellation?.IsCancellationRequested != false) return;
                if (accepted.ExpiresAtUnixSeconds <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                    throw new EffectivePolicyUnavailableException();
                if (changes is not null)
                {
                    if (network is null || changes.ProfileId != profile.Id || changes.SessionGeneration != id)
                        throw new InvalidDataException("Politique réseau incompatible avec la session");
                    network.ApplyConnected(changes);
                }
                State("Connected");
            }
        }
        catch (Exception ex)
        {
            lock (gate)
            {
                if (sessionId != id || state != "Connecting") return;
                unconfirmed = true;
                State("Quarantine", ex is EffectivePolicyUnavailableException ? "effective_policy_unavailable" : "network_apply_failed");
                cancellation?.Cancel();
            }
        }
    }
    private async Task WatchDrain(Guid id)
    {
        await Task.Delay(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        lock (gate) if (sessionId == id && state == "Disconnecting") { unconfirmed = true; State("Quarantine", "drain_timeout"); }
    }
    internal async Task StopAsync()
    {
        Task? task;
        lock (gate)
        {
            stopping = true;
            if (sessionTask is { IsCompleted: false })
            {
                if (state is "Connecting" or "Connected") State("Disconnecting");
                cancellation!.Cancel();
            }
            task = sessionTask;
        }
        if (task is not null && await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(4))).ConfigureAwait(false) != task)
            throw new IOException("Drainage non confirmé");
        lock (gate) if (state == "Quarantine") throw new IOException("Révocation non confirmée");
    }
}
