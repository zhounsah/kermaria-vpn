using System.Collections;
using Kermaria.Rras;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;

internal static class CorrelationTests
{
    internal static void Run()
    {
        int checks = 0;
        void Check(bool value, string label) { checks++; if (!value) throw new Exception(label); }
        Guid id = new("81287663-767a-4eac-8baa-a1f693c8e268");
        var identity = new RrasReportedIdentity("LAB_ONLY-user", "LAB_ONLY");
        var native = new RAS_CONNECTION_EX {
            Header = ProjectionDecoder.Header(), hConnection = new HANDLE((nint)42),
            guid = id, dwConnectionFlags = (RAS_FLAGS)0x10
        };
        native.ProjectionInfo.projectionInfoType = 2;
        identity.UserName.AsSpan().CopyTo(native.wszUserName.AsSpan());
        identity.LogonDomain.AsSpan().CopyTo(native.wszLogonDomain.AsSpan());
        var decoded = new List<ReportedRrasProjection>();
        Check(ProjectionDecoder.TryAdd(native, new(), new(), decoded), "native structure fixture decoded");
        var session = decoded.Single();
        Check(session.SessionId == id && session.Identity == identity && session.Protocol == RrasProjectionProtocol.Ikev2,
            "GUID and identity must come from the same native structure");
        ProjectionSnapshot Page(params ReportedRrasProjection[] items) => new(SessionReadStatus.Available, items, null);
        RrasSessionMatch Match(ProjectionSnapshot? page) => RrasSessionCorrelation.Match(page, id, identity);
        Check(Match(Page(session)) == RrasSessionMatch.Ikev2Reported, "exact correlation");
        Check(session.RawQuarantineState == 0, "quarantine state must come from the native structure");
        foreach (uint state in new uint[] { 1, 2 })
        {
            native.rasQuarState = (RAS_QUARANTINE_STATE)state; decoded.Clear();
            Check(ProjectionDecoder.TryAdd(native, new(), new(), decoded) && decoded[0].RawQuarantineState == state &&
                Match(Page(decoded[0])) == RrasSessionMatch.DormantOrQuarantined,
                "native quarantine/probation must refuse even without flag 0x08");
        }
        native.rasQuarState = (RAS_QUARANTINE_STATE)3; decoded.Clear();
        Check(ProjectionDecoder.TryAdd(native, new(), new(), decoded) &&
            Match(Page(decoded[0])) == RrasSessionMatch.QuarantineStateUnknown, "NOT_CAPABLE is unknown, not normal");
        native.rasQuarState = 0;
        Check(Match(Page(session with { RawQuarantineState = null })) == RrasSessionMatch.Unavailable,
            "legacy/missing quarantine state must not default to normal");
        foreach (uint state in new uint[] { 4, uint.MaxValue })
            Check(Match(Page(session with { RawQuarantineState = state })) == RrasSessionMatch.Unavailable,
                "unknown quarantine enumeration fails closed");
        Check(Match(Page(session, session with { SessionId = Guid.NewGuid(), RawQuarantineState = null })) ==
            RrasSessionMatch.Unavailable, "invalid state after the matched session must invalidate the whole page");
        Check(!session.ToString().Contains(identity.UserName, StringComparison.Ordinal) &&
              !session.ToString().Contains(identity.LogonDomain, StringComparison.Ordinal), "diagnostic string redacted");
        Check(Match(Page()) == RrasSessionMatch.SessionMissing, "missing session");
        Check(Match(Page(session with { SessionId = Guid.NewGuid() })) == RrasSessionMatch.SessionMissing, "same name is not session identity");
        Check(Match(Page(session with { Identity = null })) == RrasSessionMatch.IdentityMissing, "missing identity");
        foreach (var other in new[] {
            identity with { UserName = "other" }, identity with { LogonDomain = "other" },
            identity with { UserName = identity.UserName.ToUpperInvariant() },
            identity with { UserName = identity.UserName + " " },
            new RrasReportedIdentity("LAB_ONLY", "LAB_ONLY-user") })
            Check(Match(Page(session with { Identity = other })) == RrasSessionMatch.IdentityMismatch, "exact tuple required");
        foreach (byte tag in new byte[] { 0, 1, 3, 255 })
            Check(Match(Page(session with { RawProjectionType = tag, Protocol = RrasProjectionProtocol.Unknown })) ==
                RrasSessionMatch.UnknownProtocol, "PPP or unknown projection cannot prove IKEv2/SSTP");
        foreach (uint flags in new uint[] { 0, 1, 0x11, 0x40, 0x80000010 })
            Check(Match(Page(session with { RawFlags = flags, Protocol = RrasProjectionProtocol.Unknown })) ==
                RrasSessionMatch.UnknownProtocol, "ambiguous or unknown flags");
        foreach (uint flags in new uint[] { 0x18, 0x30, 0x38 })
            Check(Match(Page(session with { RawFlags = flags })) == RrasSessionMatch.DormantOrQuarantined, "unusable IKEv2 state");
        Check(Match(Page(session with { RawFlags = 0x12 })) == RrasSessionMatch.Ikev2Reported, "documented messenger bit");
        foreach (var input in new ProjectionSnapshot?[] {
            null, new(SessionReadStatus.Unavailable, new[] { session }, 5),
            new(SessionReadStatus.Available, new[] { session }, 5), new((SessionReadStatus)99, new[] { session }, null),
            new(SessionReadStatus.Available, null!, null), Page(session, session),
            Page(session, session with { Identity = identity with { UserName = "other" } }),
            Page(session with { SessionId = Guid.Empty }), Page(null!),
            Page(session with { Protocol = (RrasProjectionProtocol)99 }),
            Page(session with { Protocol = RrasProjectionProtocol.Unknown }),
            Page(session with { RawProjectionType = 1 }),
            Page(session with { Identity = identity with { UserName = "" } }),
            Page(session with { Identity = identity with { UserName = "x\n" } }),
            Page(session with { Identity = identity with { UserName = "\ud800" } }),
            Page(session with { Identity = identity with { UserName = new string('x', 257) } }),
            Page(session with { Identity = identity with { LogonDomain = new string('x', 16) } }),
            new(SessionReadStatus.Available, new BrokenList(session, 0), null),
            new(SessionReadStatus.Available, new BrokenList(session, 2), null),
            new(SessionReadStatus.Available, new BrokenList(session, 4097), null),
            new(SessionReadStatus.Available, new BrokenList(session, -1), null),
            new(SessionReadStatus.Available, new BrokenList(session, 1, true), null) })
            Check(Match(input) == RrasSessionMatch.Unavailable, "invalid/partial snapshot must fail closed");
        foreach (var expected in new RrasReportedIdentity?[] {
            null, identity with { UserName = " " }, identity with { LogonDomain = "" },
            identity with { UserName = "bad\0name" }, identity with { LogonDomain = "\ud800" } })
            Check(RrasSessionCorrelation.Match(Page(session), id, expected) == RrasSessionMatch.InvalidRequest, "invalid request");
        Check(RrasSessionCorrelation.Match(Page(session), Guid.Empty, identity) == RrasSessionMatch.InvalidRequest, "empty GUID");
        // No identity substitution from the expected tuple when native names are absent.
        native.wszUserName.AsSpan().Clear(); decoded.Clear();
        Check(ProjectionDecoder.TryAdd(native, new(), new(), decoded) && decoded[0].Identity is null &&
            Match(Page(decoded[0])) == RrasSessionMatch.IdentityMissing, "absent native name is never fabricated");
        native.wszUserName.AsSpan()[0] = 'x'; native.wszLogonDomain.AsSpan().Clear(); decoded.Clear();
        Check(ProjectionDecoder.TryAdd(native, new(), new(), decoded) && decoded[0].Identity is null, "absent domain not inferred");
        native.wszUserName.AsSpan().Fill('x'); decoded.Clear();
        Check(!ProjectionDecoder.TryAdd(native, new(), new(), decoded) && decoded.Count == 0, "unterminated native identity rejected");
        Console.WriteLine($"RRAS correlation: {checks} fixture checks passed; no native RRAS read, certificate proof or admission.");
    }

    private sealed class BrokenList(ReportedRrasProjection item, int count, bool throws = false) : IReadOnlyList<ReportedRrasProjection>
    {
        public int Count => count;
        public ReportedRrasProjection this[int index] => throw new NotSupportedException();
        public IEnumerator<ReportedRrasProjection> GetEnumerator()
        {
            yield return item;
            if (throws) throw new InvalidOperationException("LAB_ONLY reader failure");
        }
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
