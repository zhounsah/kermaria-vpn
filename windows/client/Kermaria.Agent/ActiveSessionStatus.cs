using System.Net;
using System.Net.NetworkInformation;
using System.Security.Authentication;
using Kermaria.NativeVpn;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

// One instance per connection attempt. Never infer an observation from a profile.
internal sealed class ActiveSessionStatus(string profileId, string protocol, string organization, string hub, string? subjectSid)
{
    private readonly object gate = new();
    private readonly Guid attempt = Guid.NewGuid();
    private VpnSessionObservation? observation;
    private DateTimeOffset updated = DateTimeOffset.UtcNow;
    private string? reason;

    // Direct connections learn their organization only from a successful admission.
    internal void BindDirectOrganization(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) throw new AuthenticationException("Organisation de session absente");
        lock (gate)
        {
            if (reason is not null || organization != "") throw new InvalidOperationException("Organisation de session déjà fixée");
            organization = value;
        }
    }

    internal void Observe(VpnSessionObservation value)
    {
        lock (gate)
        {
            if ((profileId == "direct-ethernet" && organization.Length == 0) ||
                value.ProfileId != profileId || value.Protocol != protocol || value.Organization != organization || value.Hub != hub ||
                !VpnProtocols.TransportMatches(protocol, value.Transport) || value.InterfaceIndex == 0 ||
                !Guid.TryParse(value.InterfaceId, out var id) || id == Guid.Empty || !IPAddress.TryParse(value.LocalAddress, out _))
                throw new AuthenticationException("Observation non liée à la demande VPN");
            if (reason is not null) throw new InvalidOperationException("Observation après fermeture de session");
            observation = Copy(value); updated = DateTimeOffset.UtcNow;
        }
    }

    internal void End(Exception? error, bool cancelled)
    {
        lock (gate)
        {
            reason = error switch
            {
                AggregateException aggregate when aggregate.Flatten().InnerExceptions.All(item => item is OperationCanceledException or TapDhcpCleanupException) &&
                    aggregate.Flatten().InnerExceptions.OfType<TapDhcpCleanupException>().Count() == 1 =>
                    aggregate.Flatten().InnerExceptions.OfType<TapDhcpCleanupException>().Single().Code,
                AggregateException => "cleanup_unconfirmed",
                TapDhcpCleanupException cleanup => cleanup.Code,
                NrptReversibleWritesUnavailableException => "signed_dns_restitution_unavailable",
                PasswordDnsReconciliationRequiredException => "signed_dns_restitution_pending",
                StaleEthernetProfileException => "profile_outdated",
                // AuthenticationException also covers TLS chain and protocol
                // failures. It does not prove that the account was revoked.
                AuthenticationException => "authentication_or_security_failure",
                UnauthorizedAccessException => "access_denied",
                InvalidDataException => "configuration_or_evidence_invalid",
                OperationCanceledException when cancelled => "cancelled",
                null when cancelled => "cancelled",
                TimeoutException => "timeout",
                null => "session_ended",
                _ => "engine_failure"
            };
            observation = null; updated = DateTimeOffset.UtcNow;
        }
    }

    internal VpnSessionSnapshot Read(string state)
    {
        lock (gate)
        {
            bool verified = reason is null && observation is not null && DateTimeOffset.UtcNow-updated<TimeSpan.FromSeconds(3) &&
                (observation.AuthorizationExpiresAt is null || observation.AuthorizationExpiresAt>DateTimeOffset.UtcNow);
            return new(VpnSessionContract.Schema, attempt, state=="Connected" && !verified ? "Unverified" : state,
                protocol, profileId, subjectSid, updated, state=="Connected" && verified ? Copy(observation!) : null,reason);
        }
    }

    private static VpnSessionObservation Copy(VpnSessionObservation value) => value with
    { AuthorizedPrefixes = [.. value.AuthorizedPrefixes], Routes = [.. value.Routes], DnsServers = [.. value.DnsServers],
        AuthorizedDnsServers = value.AuthorizedDnsServers is null ? null : [..value.AuthorizedDnsServers] };
}

internal static class ActiveSessionEvidence
{
    internal static DateTimeOffset? AdmissionExpiry(QuicAdmissionV3Lab admission) =>
        admission.ExpiresAtUnixSeconds <= (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds()
            ? DateTimeOffset.FromUnixTimeSeconds((long)admission.ExpiresAtUnixSeconds) : null;

    internal static long? AdmissionRevision(QuicAdmissionV3Lab admission) =>
        admission.Revision <= long.MaxValue ? (long)admission.Revision : null;

    internal static void RequireNative(NativeObservation value, string protocol, uint? index = null, string? local = null)
    {
        if (protocol is not (VpnProtocols.Ikev2 or VpnProtocols.L2tpIpsec or VpnProtocols.WireGuard or VpnProtocols.OpenVpn) ||
            value.Protocol != protocol || value.InterfaceIndex == 0 || value.LocalAddress is null ||
            index is not null && value.InterfaceIndex != index || local is not null && value.LocalAddress != local)
            throw new AuthenticationException("Protocole ou interface native différent de la session autorisée");
    }

    internal static VpnSessionObservation Capture(string protocol, string transport, string profile, string organization,
        string hub, uint index, string local, string[] authorizedPrefixes, string scope,
        NativeObservation? native = null, DateTimeOffset? expires = null, long? revision = null,
        Guid? machine = null, string? certificate = null, string[]? authorizedDns = null)
    {
        if (!VpnProtocols.TransportMatches(protocol, transport) || protocol != VpnProtocols.Kermaria && native is null)
            throw new AuthenticationException("Preuve du transport sélectionné absente ou incohérente");
        if (native is not null)
        {
            RequireNative(native, protocol, index, local);
            if (!native.Negotiated) throw new AuthenticationException("Négociation native non établie");
        }
        var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => n.Supports(NetworkInterfaceComponent.IPv4) &&
            n.GetIPProperties().GetIPv4Properties()?.Index == index && n.GetIPProperties().UnicastAddresses.Any(a => a.Address.ToString() == local))
            ?? throw new InvalidDataException("Interface de session non observée");
        var routes = new WindowsRouteApi().List().Where(r => r.InterfaceIndex == index).Select(r =>
        {
            int length = System.Numerics.BitOperations.PopCount(r.Mask);
            return new VpnRouteObservation(new IPAddress(BitConverter.GetBytes(r.Destination)) + "/" + length,
                new IPAddress(BitConverter.GetBytes(r.NextHop)).ToString(), index);
        }).ToArray();
        return new(protocol, transport, profile, organization, hub, index, nic.Id, local, [.. authorizedPrefixes], routes,
            nic.GetIPProperties().DnsAddresses.Select(a => a.ToString()).ToArray(), native?.TxBytes, native?.RxBytes,
            native?.LastHandshake, expires, revision, scope, machine, certificate,authorizedDns is null ? null : [..authorizedDns]);
    }
}
