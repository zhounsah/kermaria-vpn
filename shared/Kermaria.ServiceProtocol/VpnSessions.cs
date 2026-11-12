namespace Kermaria.ServiceProtocol;

// Evidence supplied by the service only. Unknown is distinct from denied/absent.
// These DTOs contain no credentials, key material, bearer grants or raw errors.
public sealed record VpnProtocolAvailability(string Protocol, string Implementation,
    string Installation, string Configuration, string Authorization, string Gateway,
    DateTimeOffset ObservedAt, string DiagnosticCode);

public sealed record VpnRouteObservation(string Prefix, string NextHop, uint InterfaceIndex);

public sealed record VpnSessionObservation(string Protocol, string Transport, string ProfileId,
    string Organization, string Hub, uint InterfaceIndex, string InterfaceId, string LocalAddress,
    string[] AuthorizedPrefixes, VpnRouteObservation[] Routes, string[] DnsServers,
    ulong? TxBytes, ulong? RxBytes, DateTimeOffset? LastHandshake,
    DateTimeOffset? AuthorizationExpiresAt, long? PolicyRevision, string EvidenceScope,
    Guid? MachineId = null, string? ClientCertificateSha256 = null, string[]? AuthorizedDnsServers = null);

public sealed record VpnSessionSnapshot(string Schema, Guid AttemptId, string State,
    string RequestedProtocol, string ProfileId, string? SubjectSid,
    DateTimeOffset UpdatedAt, VpnSessionObservation? Observation, string? DisconnectReason);

public static class VpnSessionContract
{
    public const string Schema = "kermaria-vpn-session-v1";
    public const string Unknown = "unknown";
}
