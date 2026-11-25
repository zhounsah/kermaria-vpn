using Kermaria.Configuration;

internal static class HaCoordinationTests
{
    private static readonly HaRoleTopology Topology = new("fixture", 1, "a", "b", "a", "a");
    private static readonly HaRoleState Held = new("fixture", 1, "a", "b", HaExclusiveRole.Configuration, 1, "a", HaLocalRolePhase.Held, Guid.Empty);
    private static int checks;

    internal static void Run()
    {
        var strict = new HaCoordinationSettings("STRICT");
        var adaptive = new HaCoordinationSettings("ADAPTIVE", "a", AutoResumeLocalAuthorities: true);
        var available = new HaCoordinationSettings("AVAILABILITY_FIRST", "b", AcceptAvailabilityTradeoff: true);
        foreach (var valid in new[] { strict, adaptive, available, strict with { PreferredNode = "b" },
            adaptive with { HeartbeatIntervalMs = 250, HeartbeatTimeoutMs = 100, FailureThreshold = 1, RecoveryThreshold = 1, EvidenceMaxAgeMs = 350 },
            adaptive with { HeartbeatIntervalMs = 60000, HeartbeatTimeoutMs = 10000, FailureThreshold = 16, RecoveryThreshold = 16, EvidenceMaxAgeMs = 300000 } }) valid.Validate(Topology);
        foreach (var invalid in new[] { strict with { Profile = "strict" }, strict with { Profile = "unknown" },
            adaptive with { PreferredNode = null }, adaptive with { PreferredNode = " " }, adaptive with { PreferredNode = "A" },
            adaptive with { PreferredNode = "other" }, available with { AcceptAvailabilityTradeoff = false },
            strict with { AcceptAvailabilityTradeoff = true }, adaptive with { AcceptAvailabilityTradeoff = true },
            strict with { AutoResumeLocalAuthorities = true }, adaptive with { HeartbeatIntervalMs = 249 },
            adaptive with { HeartbeatIntervalMs = 60001 }, adaptive with { HeartbeatTimeoutMs = 99 },
            adaptive with { HeartbeatTimeoutMs = 10001 }, adaptive with { HeartbeatTimeoutMs = 1001 },
            adaptive with { FailureThreshold = 0 }, adaptive with { FailureThreshold = 17 },
            adaptive with { RecoveryThreshold = 0 }, adaptive with { RecoveryThreshold = 17 },
            adaptive with { EvidenceMaxAgeMs = 0 }, adaptive with { EvidenceMaxAgeMs = 300001 },
            adaptive with { EvidenceMaxAgeMs = 1749 } }) Reject(() => invalid.Validate(Topology));
        Reject(() => strict.Validate(Topology with { PeerNode = "A" }));

        var clock = new FixtureTime();
        var monitor = new HaPeerEvidenceMonitor(adaptive, clock);
        Check(monitor.Read().Status == "waiting", "initial evidence");
        monitor.Record(true);
        Check(monitor.Read().Status == "recovering", "first success");
        clock.Advance(100);
        monitor.Record(true);
        var reachable = monitor.Read();
        Check(reachable.Status == "reachable" && reachable.ConsecutiveSuccesses == 2, "recovery threshold");
        clock.AdjustWall(TimeSpan.FromDays(-5));
        clock.Advance(5000);
        Check(monitor.Read().Status == "reachable" && monitor.Read().AgeMs == 5000, "inclusive monotonic freshness despite wall clock change");
        clock.AdjustWall(TimeSpan.FromDays(10));
        clock.Advance(1);
        Check(monitor.Read().Status == "stale" && monitor.Read().AgeMs == 5001, "stale after boundary despite wall clock change");
        monitor.Record(true);
        Check(monitor.Read().Status == "recovering" && monitor.Read().ConsecutiveSuccesses == 1, "stale run resets before new observation");
        monitor.Record(false);
        Check(monitor.Read().Status == "suspected", "first failure");
        monitor.Record(false);
        Check(monitor.Read().Status == "suspected", "below failure threshold");
        monitor.Record(false);
        monitor.Record(false);
        Check(monitor.Read().Status == "indeterminate" && monitor.Read().ConsecutiveFailures == 3, "failure threshold and saturation");
        monitor.Record(true);
        Check(monitor.Read().Status == "recovering" && monitor.Read().ConsecutiveFailures == 0, "success resets failure run");

        void Decision(HaCoordinationSettings settings, HaRoleState? state, bool permit, HaPeerEvidence evidence, string action, string reason)
        {
            var result = HaCoordinationPolicy.Evaluate(settings, "a", state, permit, evidence);
            Check(result.Action == action && result.Reason == reason, $"decision {action}/{reason}: {result}");
        }
        var absent = monitor.Read() with { Status = "indeterminate" };
        Decision(adaptive, null, false, reachable, "manual", "uninitialized");
        Decision(adaptive, Held, true, absent, "retain", "live-local-permit");
        Decision(adaptive, Held, false, reachable, "try-reauthorize-local", "fresh-peer-reachable-exclusion-proof-still-required");
        Decision(adaptive with { AutoResumeLocalAuthorities = false }, Held, false, reachable, "manual", "automatic-resume-disabled");
        Decision(adaptive, Held with { Phase = HaLocalRolePhase.Fencing }, true, reachable, "manual", "pending-fencing");
        Decision(adaptive, Held with { Phase = HaLocalRolePhase.Released }, false, reachable, "manual", "role-not-held");
        Decision(adaptive, Held with { Phase = HaLocalRolePhase.Initial }, false, reachable, "manual", "role-not-held");
        Decision(adaptive, Held with { Holder = "b" }, false, reachable, "wait", "follower");
        Decision(available with { AutoResumeLocalAuthorities = true }, Held, false, absent, "wait", "preferred-peer-in-ambiguity");
        var firstHeartbeat = reachable with { Status = "recovering", ConsecutiveSuccesses = 1 };
        var vip = Held with { Role = HaExclusiveRole.IngressVip };
        var availabilityResume = available with { AutoResumeLocalAuthorities = true };
        Decision(availabilityResume, vip, false, firstHeartbeat, "try-reauthorize-local", "first-authenticated-heartbeat-exclusion-proof-still-required");
        Decision(availabilityResume, Held, false, firstHeartbeat, "wait", "preferred-peer-in-ambiguity");
        Decision(adaptive, vip, false, firstHeartbeat, "wait", "peer-proof-refused-or-elapsed");
        Decision(adaptive, Held, false, absent, "wait", "peer-proof-refused-or-elapsed");
        foreach (var untrusted in new[] { reachable with { Source = "other" }, reachable with { ObservedAt = null },
            reachable with { AgeMs = -1 }, reachable with { AgeMs = 5001 }, reachable with { ConsecutiveSuccesses = 1 },
            reachable with { ConsecutiveFailures = 1 }, reachable with { Status = "stale" } })
            Decision(adaptive, Held, false, untrusted, "wait", "peer-proof-refused-or-elapsed");
        Decision(adaptive, Held, false, reachable with { AgeMs = 5000 }, "try-reauthorize-local", "fresh-peer-reachable-exclusion-proof-still-required");
        Reject(() => HaCoordinationPolicy.Evaluate(adaptive, "b", Held, false, reachable));
        var supervision = new HaSupervisionMonitor(20000, clock);
        Check(supervision.Read(absent).Status == "waiting", "unobserved monitoring source");
        supervision.Record(true);
        var warning = supervision.Read(reachable);
        Check(warning is { Source: "zabbix-trigger", Status: "problem", AdvisoryOnly: true,
            Assessment: "alert-with-fresh-heartbeat", AgeMs: 0 }, "alert alongside fresh mTLS is reported separately");
        Check(supervision.Read(absent).Assessment == "alert-without-fresh-heartbeat", "alert alongside uncertain peer");
        Decision(adaptive, Held, false, absent, "wait", "peer-proof-refused-or-elapsed");
        supervision.Record(false);
        Check(supervision.Read(absent).Assessment == "trigger-ok-without-fresh-heartbeat", "OK trigger does not claim peer reachability");
        Decision(adaptive, Held, false, absent, "wait", "peer-proof-refused-or-elapsed");
        clock.AdjustWall(TimeSpan.FromDays(-3));
        clock.Advance(20000);
        Check(supervision.Read(reachable) is { Status: "ok", AgeMs: 20000 }, "monitoring freshness uses monotonic time");
        clock.Advance(1);
        Check(supervision.Read(reachable) is { Status: "stale", Assessment: "monitoring-unavailable", AgeMs: 20001 }, "expired monitoring sample");
        supervision.Record(null);
        Check(supervision.Read(reachable) is { Status: "unavailable", ObservedAt: null, AgeMs: null }, "failed read clears stale evidence");
        Console.WriteLine($"PASS {checks} HA coordination assertions (in-memory fixtures; no network)");
    }

    private static void Check(bool value, string message) { checks++; if (!value) throw new InvalidOperationException(message); }
    private static void Reject(Action action)
    {
        try { action(); } catch (ArgumentException) { checks++; return; }
        throw new InvalidOperationException("Expected invalid settings or identity to be rejected.");
    }

    private sealed class FixtureTime : TimeProvider
    {
        private long timestamp;
        private DateTimeOffset wall = DateTimeOffset.Parse("2026-01-01T00:00:00Z");
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => timestamp;
        public override DateTimeOffset GetUtcNow() => wall;
        public void Advance(long milliseconds) { timestamp += milliseconds; wall = wall.AddMilliseconds(milliseconds); }
        public void AdjustWall(TimeSpan delta) => wall += delta;
    }
}
