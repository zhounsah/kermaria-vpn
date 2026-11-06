namespace Kermaria.Rras;

/// <summary>Names reported by RRAS, not a certificate, SID or Kermaria principal.</summary>
public sealed record RrasReportedIdentity(string UserName, string LogonDomain)
{
    // Avoid exposing account names through a record's implicit diagnostic string.
    public override string ToString() => "RrasReportedIdentity { redacted }";
}

public enum RrasSessionMatch
{
    InvalidRequest, Unavailable, SessionMissing, IdentityMissing, IdentityMismatch,
    UnknownProtocol, DormantOrQuarantined, Ikev2Reported,
    QuarantineStateUnknown, ReadDeadline, SnapshotChanged
}

/// <summary>
/// Exact diagnostic correlation within a single EnumEx snapshot. The caller
/// owns snapshot provenance and freshness. No result establishes admission,
/// certificate possession, principal authorization or an active data path.
/// </summary>
public static class RrasSessionCorrelation
{
    public static RrasSessionMatch Match(ProjectionSnapshot? snapshot, Guid sessionId, RrasReportedIdentity? expectedIdentity)
    {
        if (sessionId == Guid.Empty || !ValidIdentity(expectedIdentity)) return RrasSessionMatch.InvalidRequest;
        if (snapshot is null || snapshot.Status != SessionReadStatus.Available || snapshot.ErrorCode is not null || snapshot.Sessions is null)
            return RrasSessionMatch.Unavailable;
        try
        {
            int count = snapshot.Sessions.Count;
            if (count is < 0 or > 4096) return RrasSessionMatch.Unavailable;
            var seen = new HashSet<Guid>();
            ReportedRrasProjection? match = null;
            int captured = 0;
            foreach (var item in snapshot.Sessions)
            {
                // Validate the entire page, including entries after a match.
                if (++captured > count || item is null || item.SessionId == Guid.Empty || !seen.Add(item.SessionId) ||
                    item.Protocol != ProjectionDecoder.Classify(item.RawProjectionType, item.RawFlags) ||
                    item.RawQuarantineState is null or > 3 ||
                    (item.Identity is not null && !ValidIdentity(item.Identity))) return RrasSessionMatch.Unavailable;
                if (item.SessionId == sessionId) match = item;
            }
            if (captured != count || snapshot.Sessions.Count != count) return RrasSessionMatch.Unavailable;
            if (match is null) return RrasSessionMatch.SessionMissing;
            if (match.Identity is null) return RrasSessionMatch.IdentityMissing;
            // Never merge domain/user into an ambiguous string, trim, fold case
            // or resolve an alias. A trusted identity mapper is a separate gate.
            if (!string.Equals(match.Identity.UserName, expectedIdentity!.UserName, StringComparison.Ordinal) ||
                !string.Equals(match.Identity.LogonDomain, expectedIdentity.LogonDomain, StringComparison.Ordinal))
                return RrasSessionMatch.IdentityMismatch;
            if (match.Protocol != RrasProjectionProtocol.Ikev2) return RrasSessionMatch.UnknownProtocol;
            if ((match.RawFlags & 0x28) != 0 || match.RawQuarantineState is 1 or 2) return RrasSessionMatch.DormantOrQuarantined;
            // NOT_CAPABLE (3) is documented as unknown, not normal/unquarantined.
            if (match.RawQuarantineState != 0) return RrasSessionMatch.QuarantineStateUnknown;
            return RrasSessionMatch.Ikev2Reported;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        {
            return RrasSessionMatch.Unavailable;
        }
    }

    private static bool ValidIdentity(RrasReportedIdentity? identity) => identity is not null &&
        ValidText(identity.UserName, 256) && ValidText(identity.LogonDomain, 15);

    private static bool ValidText(string? text, int maximum) => !string.IsNullOrWhiteSpace(text) && text.Length <= maximum &&
        !text.Any(c => char.IsControl(c) || char.IsSurrogate(c));
}
