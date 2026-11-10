using System.Net;
using System.Net.Sockets;
using Kermaria.Rras;

namespace Kermaria.NativeGateway.Transport;

// Supplemental fields require a trusted collector. They are not inferred from IP, user name, or a port label.
public sealed record RrasInterfaceIdentity(uint Index, ulong Luid, Guid InterfaceId);
public sealed record RrasConnectionCoordinates(Guid SessionId, RrasInterfaceIdentity Interface,
    IPAddress ClientAddress, IPAddress ServerAddress, RrasTransportProtocol Protocol);
public sealed record RrasCoordinatesSnapshot(ProjectionSnapshot Projection,
    IReadOnlyList<RrasConnectionCoordinates> Connections, DateTimeOffset CapturedAt)
{
    public IReadOnlyList<NativeRrasProjectionDetails> NativeDetails { get; init; } = [];
    public string? ReadFailure { get; init; }
}
public enum ConnectionCorrelationStatus { InvalidRequest, Unavailable, Stale, MissingCoordinates, Ambiguous, Mismatch, DiagnosticMatch }
public sealed record ConnectionCorrelationResult(ConnectionCorrelationStatus Status, RrasSessionMatch? ProjectionMatch = null)
{
    public bool KerberosAuthenticated => false;
    public bool AdmissionEnabled => false;
    public bool InterfaceBindingProven => false;
}

/// <summary>Diagnostic correlation only. No admission or identity is derived from an address match.</summary>
public sealed class MprAdminConnectionCorrelation
{
    private readonly Func<RrasCoordinatesSnapshot?> read;
    private readonly TimeProvider clock;

    public MprAdminConnectionCorrelation() : this(new NativeRrasConnectionReader().Read, TimeProvider.System) { }
    public MprAdminConnectionCorrelation(Func<RrasCoordinatesSnapshot?> read, TimeProvider clock)
        => (this.read, this.clock) = (read ?? throw new ArgumentNullException(nameof(read)), clock ?? throw new ArgumentNullException(nameof(clock)));

    public RrasCoordinatesSnapshot? ReadSnapshot() => read();

    public ConnectionCorrelationResult ReadAndMatch(RrasConnectionCoordinates expected, RrasReportedIdentity identity, TimeSpan maximumAge)
    {
        if (!Valid(expected) || maximumAge <= TimeSpan.Zero || maximumAge > TimeSpan.FromSeconds(5) ||
            RrasSessionCorrelation.Match(new(SessionReadStatus.Available, [], null), expected.SessionId, identity) == RrasSessionMatch.InvalidRequest)
            return new(ConnectionCorrelationStatus.InvalidRequest);
        try
        {
            var snapshot = read();
            if (snapshot?.Projection is null || snapshot.Connections is null) return new(ConnectionCorrelationStatus.Unavailable);
            var now = clock.GetUtcNow();
            if (snapshot.CapturedAt > now || now - snapshot.CapturedAt >= maximumAge) return new(ConnectionCorrelationStatus.Stale);
            var projectionMatch = RrasSessionCorrelation.Match(snapshot.Projection, expected.SessionId, identity);
            if (projectionMatch != RrasSessionMatch.Ikev2Reported) return new(ConnectionCorrelationStatus.Unavailable, projectionMatch);
            // PPP cannot identify L2TP in the existing native reader. Do not invent a protocol mapping.
            if (expected.Protocol != RrasTransportProtocol.Ikev2) return new(ConnectionCorrelationStatus.Unavailable, RrasSessionMatch.UnknownProtocol);
            int count = snapshot.Connections.Count;
            if (count is < 0 or > 4096) return new(ConnectionCorrelationStatus.Unavailable);
            var rows = snapshot.Connections.ToArray();
            if (rows.Length != count || snapshot.Connections.Count != count || rows.Any(r => !Valid(r))) return new(ConnectionCorrelationStatus.Unavailable);
            if (rows.Select(r => r.SessionId).Distinct().Count() != rows.Length || rows.Select(r => r.ClientAddress).Distinct().Count() != rows.Length)
                return new(ConnectionCorrelationStatus.Ambiguous);
            var row = rows.SingleOrDefault(r => r.SessionId == expected.SessionId);
            if (row is null) return new(ConnectionCorrelationStatus.MissingCoordinates, projectionMatch);
            return new(row == expected ? ConnectionCorrelationStatus.DiagnosticMatch : ConnectionCorrelationStatus.Mismatch, projectionMatch);
        }
        catch (Exception e) when (e is not OutOfMemoryException and not StackOverflowException)
        { return new(ConnectionCorrelationStatus.Unavailable); }
    }

    private static bool Valid(RrasConnectionCoordinates? row) => row is not null && row.SessionId != Guid.Empty &&
        row.Interface is { Index: > 0, Luid: > 0 } && row.Interface.InterfaceId != Guid.Empty && Enum.IsDefined(row.Protocol) &&
        Private(row.ClientAddress) && Private(row.ServerAddress) && !row.ClientAddress.Equals(row.ServerAddress);
    private static bool Private(IPAddress? ip)
    {
        if (ip?.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        return b[0] == 10 || b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168;
    }
}
