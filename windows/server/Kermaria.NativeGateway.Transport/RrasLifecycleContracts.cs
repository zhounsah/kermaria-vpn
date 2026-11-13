using System.Net;
using Kermaria.NetworkAccess;
using Kermaria.Rras;

namespace Kermaria.NativeGateway.Transport;

public sealed record RrasTransportPlan(string ServerMachineName, Guid ServerSmbiosId, string HubId,
    string ClientPool, string GatewayIp, ushort Ikev2EndpointPort, ushort L2tpEndpointPort,
    string ServerCertificateThumbprint, string BorrowedNatName, string BorrowedNatPrefix);

// Supplied only by the trusted parent AFTER cryptographic verification; never accepted from client JSON.
public sealed record RrasCryptoAssociation(Guid LeaseId, Guid RrasSessionId, string Protocol,
    string SubjectSid, string ClientCertificateSha256, string EvidenceId, DateTimeOffset ExpiresAt);

public sealed record RrasConnectionEvidence(Guid SessionId, RrasReportedIdentity? ReportedIdentity,
    string? ClientIp, string? ServerIp, byte ProjectionType, uint Flags, uint? Quarantine,
    ulong? InterfaceLuid, string CoordinatesStatus)
{
    public string? TransportRemoteEndpoint { get; init; }
    public string? TransportLocalEndpoint { get; init; }
    public uint AuthenticationProtocol { get; init; }
    public uint EncryptionMethod { get; init; }
    public DateTimeOffset ObservedAt { get; init; }
    public uint ConnectionDurationSeconds { get; init; }
    public Guid? InterfaceGuid { get; init; }
    public RrasNativePortEvidence? NativePort { get; init; }
    public uint? PppLocalAuthenticationProtocol { get; init; }
    public uint? PppLocalAuthenticationData { get; init; }
    public uint? PppRemoteAuthenticationProtocol { get; init; }
    public uint? PppRemoteAuthenticationData { get; init; }
    public uint? PppLcpError { get; init; }
}
public sealed record RrasNativePortEvidence(long ConnectionHandle, long PortHandle, uint Condition,
    string DeviceType, string MediaName, string DeviceName);
public sealed record AuthenticatedRrasConnection(Guid LeaseId, RrasConnectionEvidence Connection);
public sealed record BorrowedNatObservation(string Name, string Prefix, bool Active);
public sealed record LocalSamAccount(string UserName, string Sid, string OwnershipMarker)
{
    public override string ToString() => "LocalSamAccount { redacted }";
}
public sealed record CreatedLocalSamAccount(LocalSamAccount Account, byte[] PasswordUtf8)
{
    public override string ToString() => "CreatedLocalSamAccount { redacted }";
}

public interface IRrasLifecycleAuthority
{
    void CheckOperation(NativeBackendRequest request, RrasTransportPlan plan);
    // Must verify a cryptographic association to this exact RRAS session/protocol, not an IP-only assertion.
    void VerifyCryptoAssociation(NativeBackendContext context, RrasConnectionEvidence connection, RrasCryptoAssociation association);
    // Parent removes admission before transport teardown. No WFP code is present in Transport.
    void RevokeAdmission(NativeBackendContext context, string reason);
}

public interface IRrasLifecyclePlatform
{
    void CheckLocalMachine(RrasTransportPlan plan);
    BorrowedNatObservation? ReadBorrowedNat(string name);
    CreatedLocalSamAccount CreateLocalAccount(Guid leaseId, DateTimeOffset expiresAt);
    void RenewLocalAccount(LocalSamAccount account, DateTimeOffset expiresAt);
    void DisableLocalAccount(LocalSamAccount account);
    void DeleteLocalAccount(LocalSamAccount account);
    IReadOnlyList<RrasConnectionEvidence> ReadConnections();
    void DisconnectOwnedConnection(Guid sessionId, RrasReportedIdentity? expectedIdentity);
}

internal static class RrasTransportValidation
{
    internal static void Plan(RrasTransportPlan plan)
    {
        if (plan is null || string.IsNullOrWhiteSpace(plan.ServerMachineName) || plan.ServerMachineName.Length > 15 || plan.ServerSmbiosId == Guid.Empty ||
            !ManagedNativeContract.Id(plan.HubId) || plan.Ikev2EndpointPort == 0 || plan.L2tpEndpointPort == 0 ||
            plan.ServerCertificateThumbprint is not { Length: 40 } || !plan.ServerCertificateThumbprint.All(Uri.IsHexDigit) ||
            string.IsNullOrWhiteSpace(plan.BorrowedNatName) || plan.BorrowedNatName.Length > 128 || plan.BorrowedNatName.Any(char.IsControl))
            throw new InvalidDataException("Plan RRAS explicite invalide.");
        var pool = NetworkGrantVerifier.Prefix(plan.ClientPool);
        var nat = NetworkGrantVerifier.Prefix(plan.BorrowedNatPrefix);
        var gateway = ManagedNativeContract.Address(plan.GatewayIp);
        if (pool.PrefixLength > 30 || !pool.Contains(gateway) || !nat.Contains(pool.BaseAddress) || nat.PrefixLength > pool.PrefixLength ||
            !UsableHost(plan.ClientPool, plan.GatewayIp)) throw new InvalidDataException("Plan RRAS hors du NAT emprunté.");
    }
    internal static void Context(NativeBackendContext c, RrasTransportPlan plan, DateTimeOffset now)
    {
        if (c is null || c.LeaseId == Guid.Empty || c.MachineId == Guid.Empty || !ManagedNativeContract.Id(c.Organization) ||
            !ManagedNativeContract.Id(c.ClientId) || c.Hub != plan.HubId || c.Protocol is not ("ikev2" or "l2tp_ipsec") ||
            !ManagedNativeContract.Sid(c.SubjectSid) || !ManagedNativeContract.Hash(c.ClientCertificateSha256) || c.PolicyRevision <= 0 ||
            c.ExpiresAt.Offset != TimeSpan.Zero || c.ExpiresAt <= now || c.ExpiresAt - now > TimeSpan.FromMinutes(3) ||
            c.AllowedPrefixes is not { Length: > 0 and <= 128 } || c.DnsServers is not { Length: 0 } ||
            c.AllowedPrefixes.Distinct(StringComparer.Ordinal).Count() != c.AllowedPrefixes.Length)
            throw new InvalidDataException("Contexte RRAS natif invalide ou expiré ; DNS non transposé refusé.");
        _ = ManagedNativeContract.Address(c.TransportClientIp);
        var pool = NetworkGrantVerifier.Prefix(plan.ClientPool);
        foreach (string prefix in c.AllowedPrefixes)
        {
            var p = NetworkGrantVerifier.Prefix(prefix);
            if (p.Contains(pool.BaseAddress) || pool.Contains(p.BaseAddress)) throw new InvalidDataException("Droit recouvrant le pool RRAS.");
        }
    }
    internal static bool UsableHost(string prefix, string ip)
    {
        var network = NetworkGrantVerifier.Prefix(prefix);
        var address = ManagedNativeContract.Address(ip);
        if (!network.Contains(address)) return false;
        uint a = Value(address), first = Value(network.BaseAddress), mask = uint.MaxValue >> network.PrefixLength;
        return a != first && a != (first | mask);
    }
    private static uint Value(IPAddress ip) { byte[] b = ip.GetAddressBytes(); return (uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3]; }
}
