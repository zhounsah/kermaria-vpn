namespace Kermaria.Configuration;

public sealed record HaCoordinationSettings(string Profile, string? PreferredNode = null,
    int HeartbeatIntervalMs = 1000, int HeartbeatTimeoutMs = 750, int FailureThreshold = 3,
    int RecoveryThreshold = 2, int EvidenceMaxAgeMs = 5000, bool AutoResumeLocalAuthorities = false,
    bool AcceptAvailabilityTradeoff = false)
{
    public void Validate(HaRoleTopology topology)
    {
        ArgumentNullException.ThrowIfNull(topology);
        ValidateValues();
        if (string.IsNullOrWhiteSpace(topology.LocalNode) || string.IsNullOrWhiteSpace(topology.PeerNode) ||
            string.Equals(topology.LocalNode, topology.PeerNode, StringComparison.OrdinalIgnoreCase) ||
            (PreferredNode is not null && PreferredNode != topology.LocalNode && PreferredNode != topology.PeerNode))
            throw new ArgumentException("Preferred node must be an exact topology member.", nameof(topology));
    }

    // The monitor has no topology; its caller must also call Validate(topology) at configuration load.
    internal void ValidateValues()
    {
        if (Profile is not ("STRICT" or "ADAPTIVE" or "AVAILABILITY_FIRST") ||
            (Profile != "STRICT" && string.IsNullOrWhiteSpace(PreferredNode)) ||
            AcceptAvailabilityTradeoff != (Profile == "AVAILABILITY_FIRST") ||
            (Profile == "STRICT" && AutoResumeLocalAuthorities) ||
            HeartbeatIntervalMs is < 250 or > 60000 || HeartbeatTimeoutMs is < 100 or > 10000 ||
            HeartbeatTimeoutMs > HeartbeatIntervalMs || FailureThreshold is < 1 or > 16 ||
            RecoveryThreshold is < 1 or > 16 || EvidenceMaxAgeMs is < 1 or > 300000 ||
            EvidenceMaxAgeMs < (long)HeartbeatTimeoutMs + HeartbeatIntervalMs)
            throw new ArgumentException("Invalid HA coordination settings.");
    }
}

public sealed record HaPeerEvidence(string Status, string Source, DateTimeOffset? ObservedAt, long? AgeMs,
    int ConsecutiveSuccesses, int ConsecutiveFailures);

/// <summary>Tracks heartbeat observations only; absence of a response is never proof of exclusion.</summary>
public sealed class HaPeerEvidenceMonitor
{
    private const string Source = "authenticated-role-heartbeat";
    private readonly HaCoordinationSettings settings;
    private readonly TimeProvider time;
    private readonly object gate = new();
    private long timestamp;
    private DateTimeOffset? observedAt;
    private int successes;
    private int failures;

    public HaPeerEvidenceMonitor(HaCoordinationSettings settings, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.ValidateValues();
        this.settings = settings;
        this.time = time ?? TimeProvider.System;
    }

    public void Record(bool authenticatedResponse)
    {
        lock (gate)
        {
            long now = time.GetTimestamp();
            if (observedAt is not null &&
                time.GetElapsedTime(timestamp, now) > TimeSpan.FromMilliseconds(settings.EvidenceMaxAgeMs))
                successes = failures = 0;
            timestamp = now;
            observedAt = time.GetUtcNow();
            if (authenticatedResponse)
            {
                successes = Math.Min(successes + 1, settings.RecoveryThreshold);
                failures = 0;
            }
            else
            {
                failures = Math.Min(failures + 1, settings.FailureThreshold);
                successes = 0;
            }
        }
    }

    public HaPeerEvidence Read()
    {
        lock (gate)
        {
            if (observedAt is null) return new("waiting", Source, null, null, 0, 0);
            var elapsed = time.GetElapsedTime(timestamp, time.GetTimestamp());
            long age = Math.Max(0, (long)elapsed.TotalMilliseconds);
            string status = elapsed > TimeSpan.FromMilliseconds(settings.EvidenceMaxAgeMs) ? "stale" :
                failures >= settings.FailureThreshold ? "indeterminate" :
                failures > 0 ? "suspected" :
                successes >= settings.RecoveryThreshold ? "reachable" : "recovering";
            return new(status, Source, observedAt, age, successes, failures);
        }
    }
}

public record HaRoleCoordinationDecision(string Action, string Reason);

/// <summary>Advisory only. A reauthorization attempt still requires the authority's fresh exclusion proof.</summary>
public static class HaCoordinationPolicy
{
    public static HaRoleCoordinationDecision Evaluate(HaCoordinationSettings settings, string localNode,
        HaRoleState? state, bool localPermit, HaPeerEvidence peer)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(peer);
        settings.ValidateValues();
        if (string.IsNullOrWhiteSpace(localNode)) throw new ArgumentException("Local node is required.", nameof(localNode));
        if (state is null) return new("manual", "uninitialized");
        settings.Validate(new HaRoleTopology(state.ClusterId, state.Generation, state.LocalNode, state.PeerNode,
            state.LocalNode, state.LocalNode));
        if (localNode != state.LocalNode) throw new ArgumentException("Local node does not match the role state.", nameof(localNode));
        bool freshAuthenticated = peer.Source == "authenticated-role-heartbeat" && peer.ObservedAt is not null &&
            peer.AgeMs is >= 0 && peer.AgeMs <= settings.EvidenceMaxAgeMs &&
            peer.ConsecutiveSuccesses >= 1 && peer.ConsecutiveFailures == 0;
        bool reachable = freshAuthenticated && peer.Status == "reachable" &&
            peer.ConsecutiveSuccesses >= settings.RecoveryThreshold;
        bool earlyVipAttempt = freshAuthenticated && peer.Status == "recovering" &&
            state.Role == HaExclusiveRole.IngressVip && settings.Profile == "AVAILABILITY_FIRST";
        string unavailableReason = settings.PreferredNode == state.PeerNode
            ? "preferred-peer-in-ambiguity" : "peer-proof-refused-or-elapsed";
        if (state.Phase == HaLocalRolePhase.Fencing) return new("manual", "pending-fencing");
        if (state.Holder != localNode) return new("wait", reachable ? "follower" : unavailableReason);
        if (state.Phase != HaLocalRolePhase.Held) return new("manual", "role-not-held");
        if (localPermit) return new("retain", "live-local-permit");
        if (!reachable && !earlyVipAttempt)
            return new("wait", unavailableReason);
        if (!settings.AutoResumeLocalAuthorities) return new("manual", "automatic-resume-disabled");
        if (earlyVipAttempt)
            return new("try-reauthorize-local", "first-authenticated-heartbeat-exclusion-proof-still-required");
        return new("try-reauthorize-local", "fresh-peer-reachable-exclusion-proof-still-required");
    }
}
