using System.Collections;
using Kermaria.Rras;

internal static class CorrelationReadTests
{
    internal static void Run()
    {
        int checks = 0;
        void Check(bool condition) { checks++; if (!condition) throw new InvalidOperationException($"RRAS LAB_ONLY contrôle {checks}"); }
        Guid id = Guid.NewGuid();
        var identity = new RrasReportedIdentity("LAB_ONLY-user", "LAB_ONLY");
        var session = new ReportedRrasProjection(RrasProjectionProtocol.Ikev2, 2, 0x10) {
            SessionId = id, Identity = identity, RawQuarantineState = 0 };
        ProjectionSnapshot Page(params ReportedRrasProjection[] rows) => new(SessionReadStatus.Available, rows, null);
        var budget = TimeSpan.FromSeconds(1);
        var clock = new Clock();
        int calls = 0;
        var source = new WindowsRrasSessionCorrelator(() => { calls++; return Page(session); }, clock);
        var result = source.ReadAndMatch(id, identity, budget);
        Check(result.Match == RrasSessionMatch.Ikev2Reported && calls == 2 && !result.AdmissionEnabled);
        Check(!result.ToString().Contains(identity.UserName, StringComparison.Ordinal));
        foreach (var limit in new[] { TimeSpan.Zero, TimeSpan.FromMilliseconds(-1), TimeSpan.FromSeconds(6) })
        {
            Check(source.ReadAndMatch(id, identity, limit).Match == RrasSessionMatch.InvalidRequest);
            Check(calls == 2);
        }
        Check(source.ReadAndMatch(Guid.Empty, identity, budget).Match == RrasSessionMatch.InvalidRequest && calls == 2);
        Check(source.ReadAndMatch(id, null!, budget).Match == RrasSessionMatch.InvalidRequest && calls == 2);
        foreach (var invalid in new[] { Page(), Page(session with { Identity = identity with { UserName = "other" } }),
            Page(session with { RawQuarantineState = 1 }), Page(session with { RawQuarantineState = 2 }),
            Page(session with { RawQuarantineState = 3 }), Page(session with { RawQuarantineState = null }),
            Page(session with { RawFlags = 0x30 }), Page(session with { Protocol = RrasProjectionProtocol.Unknown, RawProjectionType = 1 }),
            new ProjectionSnapshot(SessionReadStatus.Unavailable, [session], 5), Page(session, session) })
        {
            calls = 0;
            var reader = new WindowsRrasSessionCorrelator(() => { calls++; return calls == 1 ? Page(session) : invalid; }, clock);
            Check(reader.ReadAndMatch(id, identity, budget).Match != RrasSessionMatch.Ikev2Reported && calls == 2);
        }
        calls = 0;
        var changed = new WindowsRrasSessionCorrelator(() => {
            calls++; return Page(session with { RawFlags = calls == 1 ? 0x10u : 0x12u }); }, clock);
        Check(changed.ReadAndMatch(id, identity, budget).Match == RrasSessionMatch.SnapshotChanged);
        calls = 0;
        var timedOut = new WindowsRrasSessionCorrelator(() => { calls++; clock.Advance(budget); return Page(session); }, clock);
        Check(timedOut.ReadAndMatch(id, identity, budget).Match == RrasSessionMatch.ReadDeadline && calls == 1);
        calls = 0;
        timedOut = new WindowsRrasSessionCorrelator(() => { if (++calls == 2) clock.Advance(budget); return Page(session); }, clock);
        Check(timedOut.ReadAndMatch(id, identity, budget).Match == RrasSessionMatch.ReadDeadline && calls == 2);
        var backwards = new WindowsRrasSessionCorrelator(() => { clock.Advance(-budget); return Page(session); }, clock);
        Check(backwards.ReadAndMatch(id, identity, budget).Match == RrasSessionMatch.ReadDeadline);
        var throwing = new WindowsRrasSessionCorrelator(() => throw new InvalidOperationException("secret-fixture"), clock);
        Check(throwing.ReadAndMatch(id, identity, budget).Match == RrasSessionMatch.Unavailable);
        // A reader whose second enumeration changes content must only be enumerated ONCE per capture.
        var list = new ChangingList(session); calls = 0;
        var changing = new WindowsRrasSessionCorrelator(() => {
            calls++; return calls == 1 ? new(SessionReadStatus.Available, list, null) : Page(session); }, clock);
        Check(changing.ReadAndMatch(id, identity, budget).Match == RrasSessionMatch.Ikev2Reported && list.Enumerations == 1);
        Console.WriteLine($"RRAS lecture corrélée : {checks} contrôles sur doubles ; aucune lecture serveur ni admission.");
    }

    private sealed class Clock : TimeProvider
    {
        private long timestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => timestamp;
        internal void Advance(TimeSpan duration) => timestamp += duration.Ticks;
    }
    private sealed class ChangingList(ReportedRrasProjection row) : IReadOnlyList<ReportedRrasProjection>
    {
        internal int Enumerations;
        public int Count => 1;
        public ReportedRrasProjection this[int index] => throw new NotSupportedException();
        public IEnumerator<ReportedRrasProjection> GetEnumerator()
        {
            Enumerations++;
            yield return Enumerations == 1 ? row : row with { RawQuarantineState = 1 };
        }
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
