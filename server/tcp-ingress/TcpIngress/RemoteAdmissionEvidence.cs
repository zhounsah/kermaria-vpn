using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;

namespace Kermaria.TcpIngress;

/// <summary>Explicit cluster membership expected for a peer observation.</summary>
public sealed record ObservationMember(string ClusterId, string NodeId, ulong Generation)
{
    internal bool IsValid() => AdmissionObservation.IsId(ClusterId) &&
        AdmissionObservation.IsId(NodeId) && Generation != 0;
}

public sealed record RemoteAdmissionSource(string BackendId, string Organization, ulong PolicyRevision,
    string PolicySha256, ObservationMember Expected, RemoteObservationClient Client);

/// <summary>Application evidence carried by the dedicated authenticated observation channel.</summary>
public static class RemoteAdmissionEvidence
{
    private sealed record Envelope(int Version, ObservationMember Member, AdmissionObservation Engine);

    /// <summary>Publish evidence from the configured local engine, retaining its original timestamps.</summary>
    public static Func<CancellationToken, Task<byte[]?>> CreatePublisher(LocalAdmissionSource source, Backend backend,
        ObservationMember member, TimeSpan maxAge, TimeProvider? clock = null)
    {
        if (member is null || !member.IsValid() || maxAge <= TimeSpan.FromSeconds(1))
            throw new ArgumentException("Invalid local observation membership or freshness.");
        var probe = new LocalAdmissionProbe(source, backend, clock ?? TimeProvider.System, maxAge);
        return async cancellationToken =>
        {
            var sample = await probe.ReadSampleAsync(cancellationToken).ConfigureAwait(false);
            return sample is null ? null : JsonSerializer.SerializeToUtf8Bytes(
                new Envelope(1, member, sample.Observation), AdmissionObservation.JsonOptions);
        };
    }

    internal static async Task<Readiness?> ReadAsync(RemoteAdmissionSource source, Backend backend,
        TimeProvider clock, TimeSpan maxAge, CancellationToken cancellationToken)
    {
        try
        {
            var payload = await source.Client.QueryAsync(cancellationToken).ConfigureAwait(false);
            return payload is null ? null : Parse(payload, source, backend, clock.GetUtcNow(), maxAge);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or SocketException or AuthenticationException)
        {
            return null;
        }
    }

    internal static Readiness? Parse(ReadOnlySpan<byte> payload, RemoteAdmissionSource source, Backend backend,
        DateTimeOffset now, TimeSpan maxAge)
    {
        try
        {
            var observed = JsonSerializer.Deserialize<Envelope>(payload, AdmissionObservation.JsonOptions);
            return observed is { Version: 1 } && observed.Member == source.Expected
                ? observed.Engine?.Check(backend, source.Organization, source.PolicyRevision, source.PolicySha256, now, maxAge)
                : null;
        }
        catch (JsonException) { return null; }
    }
}
