using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace Kermaria.Server.Admin;

internal sealed record CoordinationPeer(string Status, string Source, DateTimeOffset? ObservedAt, ulong? AgeMs, ulong Successes, ulong Failures);
internal sealed record CoordinationRole(IngressVipState? State, bool? LocalPermit, string Action, string Reason);
internal sealed record CoordinationAttempt(Guid OperationId, int Role, DateTimeOffset At, string Outcome, ulong Epoch);
internal sealed record CoordinationSupervision(string Status, DateTimeOffset? ObservedAt, ulong? AgeMs, string Assessment);
internal sealed record CoordinationStatus(bool Enabled, string Profile, string? PreferredNode = null, string? ClusterId = null,
    ulong Generation = 0, string? LocalNode = null, string? PeerNode = null, bool AutoResume = false, bool Tradeoff = false,
    bool Listener = false, CoordinationPeer? Peer = null, CoordinationRole? Configuration = null, CoordinationRole? IngressVip = null,
    string? Audit = null, CoordinationAttempt? Attempt = null, CoordinationSupervision? Supervision = null);

internal sealed partial class ConfigurationHaClient
{
    // Null means an older server does not expose this optional endpoint.
    internal async Task<CoordinationStatus?> ReadCoordinationAsync(CancellationToken ct)
    {
        RequireSession();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // Coordination is supplemental to the authority view and must not occupy its full timeout.
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            using var doc = await Send(HttpMethod.Get, "/api/v1/ha/coordination", null, deadline.Token);
            try { return ParseCoordination(doc.RootElement); }
            catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_coordination_status"); }
        }
        catch (HttpRequestException e) when (e.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed) { return null; }
        catch (OperationCanceledException error) when (!ct.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException("coordination_read_timeout", error); }
    }

    internal static string? CoordinationConflict(CoordinationStatus? value, ConfigurationHaStatus? authority)
    {
        if (value is not { Enabled: true } || authority is null) return null;
        var role = value.Configuration!;
        var state = authority.State;
        if (state is null) return role.State is null ? null : "observation_mismatch";
        if (value.ClusterId != state.ClusterId || value.Generation != state.Generation ||
            value.LocalNode != state.LocalNode || value.PeerNode != state.PeerNode) return "scope_mismatch";
        if (role.LocalPermit is null) return null;
        var sample = role.State;
        return sample is null || sample.Epoch != state.Epoch || sample.Phase != state.Phase ||
            sample.Holder != state.Holder || sample.Transfer != state.Transfer ||
            role.LocalPermit != authority.LocalPermit ? "observation_mismatch" : null;
    }

    private static DateTimeOffset? CoordinationDate(JsonElement x, string name)
    {
        var p = Prop(x, name);
        if (p.ValueKind == JsonValueKind.Null) return null;
        if (p.ValueKind != JsonValueKind.String || !p.TryGetDateTimeOffset(out var date)) throw new FormatException();
        return date;
    }
    private static CoordinationRole ReadCoordinationRole(JsonElement x, int role, string cluster, ulong generation, string local, string peer)
    {
        var raw = Prop(x, "state"); IngressVipState? state = null;
        if (raw.ValueKind != JsonValueKind.Null)
        {
            if (role == 1)
            {
                var s = ParseState(raw);
                state = new(s.ClusterId, s.Generation, s.LocalNode, s.PeerNode, s.Role, s.Epoch, s.Holder, s.Phase, s.Transfer);
            }
            else state = ParseVipState(raw);
            if (state.ClusterId != cluster || state.Generation != generation || state.LocalNode != local || state.PeerNode != peer) throw new FormatException();
        }
        var p = Prop(x, "localPermit");
        bool? permit = p.ValueKind == JsonValueKind.Null ? null : Bool(x, "localPermit");
        if ((permit == true && (state is null || state.Phase != 2 || state.Holder != local)) ||
            (permit == null && state != null)) throw new FormatException();
        var decision = Prop(x, "decision"); string action = Str(decision, "action"), reason = Str(decision, "reason");
        if (action is not ("wait" or "manual" or "retain" or "try-reauthorize-local") || reason is not
            ("role-not-configured" or "local-role-unverifiable" or "local-proof-listener-unavailable" or "uninitialized" or "pending-fencing" or "follower" or "preferred-peer-in-ambiguity" or "peer-proof-refused-or-elapsed" or "role-not-held" or "live-local-permit" or "automatic-resume-disabled" or "first-authenticated-heartbeat-exclusion-proof-still-required" or "fresh-peer-reachable-exclusion-proof-still-required")) throw new FormatException();
        if (action == "retain" && permit != true || permit == null && reason is not ("role-not-configured" or "local-role-unverifiable"))
            throw new FormatException();
        return new(state, permit, action, reason);
    }
    private static CoordinationSupervision? ReadSupervision(JsonElement x)
    {
        if (!x.TryGetProperty("supervision", out var s) || s.ValueKind == JsonValueKind.Null) return null;
        string source = Str(s, "source"), status = Str(s, "status"), assessment = Str(s, "assessment");
        var at = CoordinationDate(s, "observedAt"); var age = NullableNum(s, "ageMs");
        if (source != "zabbix-trigger" || !Bool(s, "advisoryOnly") || (at == null) != (age == null) ||
            age > 9007199254740991UL || !(status switch
            {
                "waiting" => assessment == "waiting",
                "unavailable" or "stale" => assessment == "monitoring-unavailable",
                "problem" => assessment is "alert-with-fresh-heartbeat" or "alert-without-fresh-heartbeat",
                "ok" => assessment is "trigger-ok-with-fresh-heartbeat" or "trigger-ok-without-fresh-heartbeat",
                _ => false
            })) throw new FormatException();
        return new(status, at, age, assessment);
    }
    private static CoordinationStatus ParseCoordination(JsonElement x)
    {
        if (Str(x, "scope") != "authority-coordination") throw new FormatException();
        bool enabled = Bool(x, "enabled"); string profile = Str(x, "profile");
        if (!enabled) { if (profile != "STRICT") throw new FormatException(); return new(false, profile); }
        if (profile is not ("STRICT" or "ADAPTIVE" or "AVAILABILITY_FIRST")) throw new FormatException();
        string cluster = Id(x, "clusterId"), local = Id(x, "localNode"), peerNode = Id(x, "peerNode"); ulong generation = Num(x, "generation", true);
        if (string.Equals(local, peerNode, StringComparison.OrdinalIgnoreCase)) throw new FormatException();
        var preferredValue = Prop(x, "preferredNode"); string? preferred = preferredValue.ValueKind == JsonValueKind.Null ? null : Id(x, "preferredNode");
        if ((preferred != null && preferred != local && preferred != peerNode) || (profile != "STRICT" && preferred == null)) throw new FormatException();
        bool auto = Bool(x, "autoResumeLocalAuthorities"), tradeoff = Bool(x, "acceptAvailabilityTradeoff"), listener = Bool(x, "localProofListenerRunning");
        if ((profile == "STRICT" && auto) || tradeoff != (profile == "AVAILABILITY_FIRST")) throw new FormatException();
        var p = Prop(x, "peer"); string status = Str(p, "status"), source = Str(p, "source"); var at = CoordinationDate(p, "observedAt"); var age = NullableNum(p, "ageMs");
        ulong successes = Num(p, "consecutiveSuccesses"), failures = Num(p, "consecutiveFailures");
        if (status is not ("waiting" or "stale" or "indeterminate" or "suspected" or "reachable" or "recovering") || source != "authenticated-role-heartbeat" ||
            (at == null) != (age == null) || (status == "waiting" ? at != null || successes != 0 || failures != 0 : at == null) ||
            successes > 16 || failures > 16 || (successes > 0 && failures > 0) ||
            (status is "reachable" or "recovering" && successes == 0) ||
            (status is "suspected" or "indeterminate" && failures == 0) ||
            (status == "stale" && successes == 0 && failures == 0)) throw new FormatException();
        var configuration = ReadCoordinationRole(Prop(x, "configuration"), 1, cluster, generation, local, peerNode);
        var vip = ReadCoordinationRole(Prop(x, "ingressVip"), 2, cluster, generation, local, peerNode);
        if (!listener && (configuration.LocalPermit == true || vip.LocalPermit == true)) throw new FormatException();
        string audit = Str(x, "auditStatus"); if (audit is not ("waiting" or "recorded" or "unavailable")) throw new FormatException();
        var a = Prop(x, "lastAutomaticResume"); CoordinationAttempt? attempt = null;
        if (a.ValueKind != JsonValueKind.Null)
        {
            Guid id = Uuid(a, "operationId"); int role = checked((int)Num(a, "role")); var date = CoordinationDate(a, "at"); string outcome = Str(a, "outcome"); ulong epoch = Num(a, "epoch", true);
            if (id == Guid.Empty || role is not (1 or 2) || date == null || outcome is not ("reauthorized" or "refused" or "cancelled" or "deferred-stale-observation" or "audit-unavailable" or "reauthorized-audit-unavailable" or "refused-audit-unavailable" or "cancelled-audit-unavailable" or "deferred-stale-observation-audit-unavailable")) throw new FormatException();
            attempt = new(id, role, date.Value, outcome, epoch);
        }
        return new(true, profile, preferred, cluster, generation, local, peerNode, auto, tradeoff, listener,
            new(status, source, at, age, successes, failures), configuration, vip, audit, attempt, ReadSupervision(x));
    }
}
