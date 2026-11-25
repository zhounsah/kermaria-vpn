namespace Kermaria.Configuration;

public sealed record HaSupervisionObservation(string Source, string Status, DateTimeOffset? ObservedAt,
    long? AgeMs, bool AdvisoryOnly, string Assessment);

/// <summary>Records the freshness of a monitoring read for diagnostics. It does not issue role evidence.</summary>
public sealed class HaSupervisionMonitor
{
    private const string Source = "zabbix-trigger";
    private readonly TimeSpan maximumAge;
    private readonly TimeProvider time;
    private Sample? latest;

    private sealed record Sample(bool? Problem, DateTimeOffset At, long Timestamp);

    public HaSupervisionMonitor(int maximumAgeMs, TimeProvider? time = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumAgeMs, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maximumAgeMs, 300000);
        maximumAge = TimeSpan.FromMilliseconds(maximumAgeMs);
        this.time = time ?? TimeProvider.System;
    }

    public void Record(bool? problem) =>
        Volatile.Write(ref latest, new(problem, time.GetUtcNow(), time.GetTimestamp()));

    public HaSupervisionObservation Read(HaPeerEvidence peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        var snapshot = Volatile.Read(ref latest);
        if (snapshot is null) return new(Source, "waiting", null, null, true, "waiting");
        if (snapshot.Problem is not bool problem)
            return new(Source, "unavailable", null, null, true, "monitoring-unavailable");
        var age = time.GetElapsedTime(snapshot.Timestamp);
        long ageMs = Math.Max(0, (long)age.TotalMilliseconds);
        if (age > maximumAge)
            return new(Source, "stale", snapshot.At, ageMs, true, "monitoring-unavailable");
        bool freshPeerResponse = (peer.Status is "reachable" or "recovering") &&
            peer.Source == "authenticated-role-heartbeat" && peer.ObservedAt is not null &&
            peer.ConsecutiveSuccesses > 0 && peer.ConsecutiveFailures == 0;
        string assessment = (problem ? "alert" : "trigger-ok") +
            (freshPeerResponse ? "-with-fresh-heartbeat" : "-without-fresh-heartbeat");
        return new(Source, problem ? "problem" : "ok", snapshot.At, ageMs, true, assessment);
    }
}
