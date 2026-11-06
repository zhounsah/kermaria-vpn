namespace Kermaria.Rras;

public sealed record RrasCorrelationReadResult(RrasSessionMatch Match, TimeSpan ReadDuration)
{
    public bool AdmissionEnabled => false;
}

/// <summary>
/// Local, read-only EnumEx correlation. Two matching captures only detect observed
/// changes; they do not constitute an atomic snapshot or a Kermaria identity proof.
/// </summary>
public sealed class WindowsRrasSessionCorrelator
{
    private readonly Func<ProjectionSnapshot> read;
    private readonly TimeProvider clock;

    public WindowsRrasSessionCorrelator() : this(new WindowsRrasProjectionReader().Read, TimeProvider.System) { }
    internal WindowsRrasSessionCorrelator(Func<ProjectionSnapshot> read, TimeProvider clock)
        => (this.read, this.clock) = (read, clock);

    public RrasCorrelationReadResult ReadAndMatch(Guid sessionId, RrasReportedIdentity expectedIdentity, TimeSpan maximumReadDuration)
    {
        var empty = new ProjectionSnapshot(SessionReadStatus.Available, Array.Empty<ReportedRrasProjection>(), null);
        if (maximumReadDuration < TimeSpan.FromMilliseconds(1) || maximumReadDuration > TimeSpan.FromSeconds(5) ||
            RrasSessionCorrelation.Match(empty, sessionId, expectedIdentity) == RrasSessionMatch.InvalidRequest)
            return new(RrasSessionMatch.InvalidRequest, TimeSpan.Zero);
        long started = clock.GetTimestamp();
        RrasCorrelationReadResult Result(RrasSessionMatch match)
        {
            var elapsed = clock.GetElapsedTime(started);
            return new(elapsed < TimeSpan.Zero || elapsed >= maximumReadDuration ? RrasSessionMatch.ReadDeadline : match, elapsed);
        }
        try
        {
            var first = Copy(read());
            var match = RrasSessionCorrelation.Match(first, sessionId, expectedIdentity);
            var firstResult = Result(match);
            if (firstResult.Match != RrasSessionMatch.Ikev2Reported) return firstResult;
            var second = Copy(read());
            match = RrasSessionCorrelation.Match(second, sessionId, expectedIdentity);
            if (match != RrasSessionMatch.Ikev2Reported) return Result(match);
            // Copy freezes each page before validation/use, including all entries AFTER a match.
            var before = first!.Sessions.Single(x => x.SessionId == sessionId);
            var after = second!.Sessions.Single(x => x.SessionId == sessionId);
            return Result(before == after ? RrasSessionMatch.Ikev2Reported : RrasSessionMatch.SnapshotChanged);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        {
            return Result(RrasSessionMatch.Unavailable);
        }
    }

    private static ProjectionSnapshot? Copy(ProjectionSnapshot? snapshot)
    {
        if (snapshot?.Status != SessionReadStatus.Available || snapshot.ErrorCode is not null || snapshot.Sessions is null) return null;
        int count = snapshot.Sessions.Count;
        if (count is < 0 or > 4096) return null;
        var copy = new List<ReportedRrasProjection>(count);
        foreach (var row in snapshot.Sessions)
        {
            if (copy.Count >= count) return null;
            copy.Add(row);
        }
        return copy.Count == count && snapshot.Sessions.Count == count
            ? new(SessionReadStatus.Available, copy.AsReadOnly(), null) : null;
    }
}
